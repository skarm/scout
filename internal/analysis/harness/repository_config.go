package harness

import (
	"cmp"
	"net/url"
	"path"
	"strings"

	"github.com/skarm/scout/internal/agentconfig"
	"github.com/skarm/scout/internal/analysis/metadata"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

func (f *repoFile) config(root *jsonconfig.Node) {
	switch f.host {
	case "vscode":
		f.workspace(root)
	case "devcontainer":
		f.container(root)
	case "github-workflow", "github-action":
		f.actions(root)
		return
	}

	f.additionalConfig(root)

	if hooks := root.Get(fieldHooks); hooks != nil && hooks.Kind != jsonconfig.KindString {
		enabled := hooks.Get("enabled")
		f.hooksConfig(hooks, root.GetOrEmpty("disableAllHooks").Bool || enabled != nil && enabled.Kind == jsonconfig.KindBool && !enabled.Bool)
	}

	for _, key := range []string{"permissions", "approval_policy", "sandbox_mode", "allowedTools", "tools", "permission"} {
		if n := root.Get(key); n != nil {
			f.entry(n, componentPermissions, key, "declared", true)
		}
	}

	f.repoServers(root)
}

func (f *repoFile) repoServers(root *jsonconfig.Node) {
	for _, key := range []string{fieldMCPServers, fieldMCPServersSnake, "mcp", "servers", fieldLSPServers} {
		n := root.Get(key)
		if key == "mcp" && f.host == report.HostOpenCode && n != nil {
			n, _ = agentconfig.OpenCodeMCPMap(root)
		}

		if n == nil {
			continue
		}

		if n.Kind == jsonconfig.KindString && artifact.RepositoryManifest(f.name) != "" {
			continue
		}

		if n.Kind != jsonconfig.KindObject {
			f.invalid("unsupported_server_config")
			continue
		}

		for _, m := range n.Members {
			v := m.Value

			f.selector = m.Key
			i := f.entry(v, componentServer, key, "configured", true)
			f.selector = ""

			if i < 0 {
				return
			}

			if cmd := v.Get(fieldCommand); cmd != nil {
				f.serverCommand(i, cmd, v)
			} else if v.Get(fieldURL) != nil {
				f.report.Entries[i].External = true

				u, err := url.Parse(v.Get(fieldURL).String)
				if err != nil || u.Hostname() == "" {
					f.gap(i, "unknown_server_domain")
					continue
				}

				domain := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
				f.report.Entries[i].DomainSHA256 = artifact.Hash([]byte(domain))
			} else {
				f.gap(i, "unsupported_server")
			}
		}
	}
}

func (f *repoFile) hooksConfig(hooks *jsonconfig.Node, disabled bool) {
	if hooks.Kind != jsonconfig.KindObject {
		f.invalid("invalid_hooks")
		return
	}

	for _, event := range hooks.Members {
		if agentconfig.HookSetting(event.Key) && (f.host == report.HostGeminiCLI || f.host == report.HostQwenCode) {
			continue
		}

		if !repositoryHookEvent(f.host, event.Key) || event.Value.Kind != jsonconfig.KindArray {
			f.invalid("unknown_hook_event")
			continue
		}

		for _, group := range event.Value.Elements {
			handlers := []*jsonconfig.Node{group}
			groupHash := ""

			if nested := group.Get(fieldHooks); nested != nil {
				if nested.Kind != jsonconfig.KindArray {
					f.invalid("invalid_hook_group")
					continue
				}

				handlers = nested.Elements
				// Hash group conditions once, excluding sibling handlers.
				context := jsonconfig.Node{Kind: jsonconfig.KindObject}

				for _, m := range group.Members {
					if m.Key != fieldHooks {
						context.Members = append(context.Members, m)
					}
				}

				groupHash = metadata.CanonicalHash(&context)
			}

			for _, h := range handlers {
				f.hookHandler(h, event.Key, groupHash, disabled)
			}
		}
	}
}

func (f *repoFile) workspace(root *jsonconfig.Node) {
	base := f.root
	if strings.HasSuffix(f.name, ".code-workspace") {
		folders := root.GetOrEmpty("folders").Elements
		if len(folders) == 1 {
			p, ok := repoPath(base, folders[0].GetOrEmpty("path").String)
			if ok {
				base = p
			} else if folders[0].GetOrEmpty("path").String != "." {
				f.invalid("unknown_workspace_folder")
				return
			}
		} else if root.Get("tasks") != nil {
			f.folders = map[string]string{}
			for _, folder := range folders {
				rel := folder.GetOrEmpty("path").String

				dir, ok := repoPath(base, rel)
				if rel == "." {
					dir, ok = base, true
				}

				label := folder.GetOrEmpty(fieldName).String
				if label == "" {
					label = path.Base(rel)
				}

				if !ok || f.folders[label] != "" {
					f.invalid("ambiguous_workspace_folders")
					return
				}

				f.folders[label] = dir
			}

			base = ""
		}

		f.debugTasks(root.Get("launch"), f.name)

		root = root.Get("tasks")
		if root != nil && root.Kind != jsonconfig.KindObject {
			f.invalid("invalid_workspace_tasks")
			return
		}
	}

	f.workspaceBase = base
	f.workspaceTasks(root, base)

	if path.Base(f.name) == "launch.json" {
		f.debugTasks(root, path.Join(path.Dir(f.name), "tasks.json"))
	}
}

func (f *repoFile) workspaceTasks(root *jsonconfig.Node, base string) {
	tasks := root.Get("tasks")
	if tasks == nil && path.Base(f.name) == "tasks.json" || tasks != nil && tasks.Kind != jsonconfig.KindArray {
		f.invalid("invalid_task_list")
		return
	}

	for _, t := range root.GetOrEmpty("tasks").Elements {
		f.task(t, root, base)
	}
}

func (f *repoFile) debugTasks(root *jsonconfig.Node, tasks string) {
	if root == nil {
		return
	}

	if root.Kind != jsonconfig.KindObject || root.Get("configurations") != nil && root.Get("configurations").Kind != jsonconfig.KindArray {
		f.invalid("invalid_debug_configurations")
		return
	}

	for _, c := range root.GetOrEmpty("configurations").Elements {
		if c.Kind != jsonconfig.KindObject {
			f.invalid("invalid_debug_configuration")
			continue
		}

		for _, key := range []string{"preLaunchTask", "postDebugTask"} {
			if n := c.Get(key); n != nil {
				i := f.entry(n, componentDebug, key, "manual_debug", false)
				if n.Kind != jsonconfig.KindString || n.String == "" {
					f.gap(i, "invalid_debug_task")
					continue
				}

				f.link(i, tasks+"\x00"+n.String, report.RelationDependsOn, "task_label")
			}
		}
	}
}

func (f *repoFile) task(t, defaults *jsonconfig.Node, base string) {
	event, condition := "manual", "user_request"

	runOn := t.Get("runOptions").Get("runOn")
	if runOn != nil && runOn.String == "folderOpen" {
		event, condition = "folderOpen", "workspace_trust_and_automatic_tasks"
	}

	f.selector, _ = t.Get("label").Text()
	i := f.entry(t, report.ComponentTask, event, condition, event != "manual")
	f.selector = ""

	if i < 0 {
		return
	}

	if options := t.Get("runOptions"); options != nil && options.Kind != jsonconfig.KindObject {
		f.gap(i, "invalid_run_options")
	}

	if runOn != nil && runOn.String != "folderOpen" && runOn.String != "default" {
		f.gap(i, "unknown_run_condition")
	}

	if order := t.Get("dependsOrder"); order != nil {
		if order.String != "sequence" && order.String != "parallel" {
			f.gap(i, "invalid_dependency_order")
		} else {
			f.report.Entries[i].Order = order.String
		}
	}

	f.taskLinks(i, t)

	typ := t.GetOrEmpty(fieldType).String
	if typ != "" && typ != "shell" && typ != "process" {
		f.gap(i, "unsupported_task_type")
	}

	if t.Get(fieldCommand) == nil && len(t.GetOrEmpty("dependsOn").Elements) == 0 && t.GetOrEmpty("dependsOn").String == "" {
		f.gap(i, "task_command_missing")
	}

	f.taskCommands(t, defaults, base, i)
}

func (f *repoFile) taskLinks(i int, t *jsonconfig.Node) {
	name, ok := t.Get("label").Text()
	label := f.name + "\x00" + name
	_, exists := f.labels[label]

	if !ok || name == "" {
		if t.Get("label") != nil {
			f.gap(i, "invalid_task_label")
		}
	} else if exists {
		f.labels[label] = -1
		f.gap(i, "ambiguous_label")
	} else {
		f.labels[label] = i
	}

	if dep := t.Get("dependsOn"); dep != nil {
		for _, v := range repoList(dep) {
			if v.Kind != jsonconfig.KindString || v.String == "" {
				f.gap(i, "invalid_task_dependency")
				continue
			}

			f.link(i, f.name+"\x00"+v.String, report.RelationDependsOn, "task_label")
		}
	}
}

func (f *repoFile) taskCommands(t, defaults *jsonconfig.Node, base string, i int) {
	taskDir := t.Get("options").Get("cwd")
	commonDir := defaults.Get("options").Get("cwd")

	for _, platform := range []string{"", "windows", "linux", "osx"} {
		var variant, platformDir *jsonconfig.Node
		if platform != "" {
			variant = t.Get(platform)

			platformDir = defaults.Get(platform).Get("options").Get("cwd")
			if variant == nil && (taskDir != nil || platformDir == nil) {
				continue
			}
		}

		cmd := cmp.Or(variant.Get(fieldCommand), t.Get(fieldCommand))
		if cmd == nil {
			continue
		}

		if cmd.Kind != jsonconfig.KindString {
			f.gap(i, "invalid_task_command")
			continue
		}

		args := cmp.Or(variant.Get(fieldArgs), t.Get(fieldArgs))
		cwd := cmp.Or(variant.Get("options").Get("cwd"), taskDir, platformDir, commonDir)

		dir := f.cwd(i, base, cwd)
		if platform != "" {
			f.signal(i, platform)
		}

		f.command(i, dir, cmd.String, args)
	}
}

func (f *repoFile) cwd(i int, base string, n *jsonconfig.Node) string {
	f.workspaceBase = base
	if n != nil && n.Kind != jsonconfig.KindString {
		f.gap(i, "unknown_working_directory")
		return ""
	}

	if base == "" {
		if n != nil {
			if dir, ok := f.namedWorkspaceDirectory(n.String); ok {
				return dir
			}
		}

		f.gap(i, "ambiguous_workspace_folders")

		return ""
	}

	if n == nil || n.String == "." || n.String == "${workspaceFolder}" || n.String == "${workspaceFolder}/" {
		return base
	}

	dir, ok := repoDirectory(base, strings.TrimPrefix(n.String, "${workspaceFolder}/"))
	if !ok {
		f.gap(i, "unknown_working_directory")
		return ""
	}

	return dir
}

func (f *repoFile) namedWorkspaceDirectory(value string) (string, bool) {
	variable, ok := strings.CutPrefix(value, "${workspaceFolder:")
	if !ok {
		return "", false
	}

	label, rest, found := strings.Cut(variable, "}")

	dir := f.folders[label]
	if !found || dir == "" {
		return "", false
	}

	f.workspaceBase = dir
	if rest == "" || rest == "/" {
		return dir, true
	}

	tail, hasSlash := strings.CutPrefix(rest, "/")
	if !hasSlash {
		return "", false
	}

	return repoDirectory(dir, tail)
}

func repoList(n *jsonconfig.Node) []*jsonconfig.Node {
	if n.Kind == jsonconfig.KindArray {
		return n.Elements
	}

	return []*jsonconfig.Node{n}
}

func (f *repoFile) container(root *jsonconfig.Node) {
	for _, key := range []string{"initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"} {
		n := root.Get(key)
		if n == nil {
			continue
		}

		if n.Kind == jsonconfig.KindObject {
			for _, m := range n.Members {
				f.lifecycle(key, m.Value)
			}
		} else {
			f.lifecycle(key, n)
		}
	}

	for _, n := range []*jsonconfig.Node{root.Get("dockerFile"), root.Get("build").Get("dockerfile"), root.Get("dockerComposeFile")} {
		if n == nil {
			continue
		}

		for _, v := range repoList(n) {
			i := f.entry(v, componentContainerBuild, "create", "local_configuration_only", true)
			if v.Kind != jsonconfig.KindString {
				f.gap(i, "invalid_build_path")
				continue
			}

			f.local(i, path.Dir(f.name), v.String, "data", "build_configuration")
		}
	}
}

func repoWords(v *jsonconfig.Node) []string {
	words := make([]string, 0, len(v.Elements))
	for _, w := range v.Elements {
		if w.Kind != jsonconfig.KindString {
			return nil
		}

		words = append(words, w.String)
	}

	return words
}

func (f *repoFile) lifecycle(key string, v *jsonconfig.Node) {
	kind := componentContainer
	if key == "initializeCommand" {
		kind = componentHost
	}

	i := f.entry(v, kind, key, "container_lifecycle", true)

	switch v.Kind {
	case jsonconfig.KindArray:
		f.argv(i, f.root, repoWords(v))
	case jsonconfig.KindString:
		f.command(i, f.root, v.String, nil)
	default:
		f.gap(i, "invalid_lifecycle_command")
	}
}

func (f *repoFile) hookHandler(h *jsonconfig.Node, event, groupHash string, disabled bool) {
	condition := "event_and_client_trust"
	if disabled || h.GetOrEmpty("disabled").Bool {
		condition = "disabled"
	}

	c := h.Get(fieldCommand)
	if f.host == report.HostCopilotCLI && c == nil {
		c = h.Get("bash")
	}

	if f.host == report.HostKimiCode {
		c = agentconfig.KimiHookCommand(h)
	}

	i := f.entry(c, report.ComponentHook, event, condition, condition != "disabled")
	if i < 0 {
		return
	}

	f.report.Entries[i].Fingerprint = identity(groupHash, metadata.CanonicalHash(h))
	if c == nil || c.Kind != jsonconfig.KindString || h.Get(fieldType) != nil && h.Get(fieldType).String != hookTypeCommand {
		f.gap(i, "unsupported_hook")
		return
	}

	f.command(i, f.cwd(i, f.root, h.Get("cwd")), c.String, h.Get(fieldArgs))

	if f.host == report.HostCopilotCLI && h.Get("powershell") != nil {
		f.gap(i, "unsupported_powershell_hook")
	}
}

func (f *repoFile) serverCommand(i int, cmd, server *jsonconfig.Node) {
	base := f.cwd(i, f.root, server.Get("cwd"))
	if base == "" {
		return
	}

	switch cmd.Kind {
	case jsonconfig.KindArray:
		f.argv(i, base, repoWords(cmd))
	case jsonconfig.KindString:
		f.command(i, base, cmd.String, server.Get(fieldArgs))
	default:
		f.gap(i, "unsupported_server")
	}
}
