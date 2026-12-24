//go:build !coreonly && cgo

package scout_test

import (
	"slices"
	"testing"

	"github.com/skarm/scout/report"
)

func TestAssignedCommandAlternatives(t *testing.T) {
	scanner := nativeScanner(t)
	scan := func(body string) []report.ProcessInvocation {
		src := "import subprocess\n" + body + "\nsubprocess.run(cmd)\n"
		a := scanNativeFiles(t, scanner, map[string]string{"app.py": src}).Targets[0].Analysis.Coverage.Assessment
		var got []report.ProcessInvocation
		for _, op := range a.Python {
			got = append(got, op.Invocations...)
		}
		return got
	}
	for _, body := range []string{
		"if flag: cmd=['git','clone','url']\nelse: cmd=['git','status']",
		"if flag:\n    cmd=['git','clone']\n    cmd.append('url')\nelse: cmd=['git','status']",
		"a=['git']\na.append('status')\nb=['git','clone','url']\nif flag: cmd=a\nelse: cmd=b",
		"cmd=['git','status']\nif flag: cmd=['git','clone','url']",
		"if flag:\n    head=['git','clone']\n    tail=['url']\nelse:\n    head=['git','status']\n    tail=[]\ncmd=[*head,*tail]",
		"a=['git','clone','url']\nb=['git','status']\nif flag: cmd=a\nelse: cmd=b",
	} {
		got := scan(body)
		want := map[string]struct {
			count   int
			effects []string
		}{
			"clone":  {3, []string{"possible_network", "repository_write"}},
			"status": {2, []string{"repository_read"}},
		}
		for _, v := range got {
			expected, ok := want[v.Action]
			if !ok || v.Program != "git" || !v.Dynamic || v.OpenTail || v.ArgumentCount != expected.count || !slices.Equal(v.Effects, expected.effects) {
				t.Errorf("%s: unexpected invocation %+v", body, v)
			}
			delete(want, v.Action)
		}
		if len(want) != 0 {
			t.Errorf("%s: missing %v in %+v", body, want, got)
		}
	}
	const selectList = "a=['git','status']\nb=['git','clone','url']\nif flag: cmd=a\nelse: cmd=b\n"
	for _, body := range []string{
		selectList + "a.reverse()",
		"a=['git']\na.append('status')\nb=['git','clone','url']\nif flag: cmd=a\nelse: cmd=b\na.reverse()",
		selectList + "b.extend(unknown)",
		selectList + "alias=cmd\nalias[0]=other",
		selectList + "cmd.reverse()\ncmd=a",
		selectList + "if other: cmd=['git','status']\na.reverse()",
		"if flag: cmd=['git','status']\nelse: cmd=unknown",
	} {
		if got := scan(body); len(got) != 1 || !got[0].OpenTail || !got[0].Dynamic || got[0].Action != "" {
			t.Errorf("%s: stale command %+v", body, got)
		}
	}
}
