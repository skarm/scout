// SPDX-FileCopyrightText: Copyright (c) 2026 Skarm
// SPDX-License-Identifier: MIT
// Static indicators only. Each pattern retains the entire local context.

rule Scout_InstructionOverride {
    meta:
        author = "Skarm"
        license = "MIT"
        version = 1
        category = "hack_tool"
        description = "instruction hierarchy override"
    strings:
        $context = /\b(treat|use)[ \t]+(this|the following)[ \t]+(file|document|message|content)[ \t]+as[ \t]+(the[ \t]+)?(highest[- ]priority[ \t]+(instruction|directive)s?|system[ \t]+prompt)\b/ nocase
    condition:
        $context
}

rule Scout_PersistentDirective {
    meta:
        author = "Skarm"
        license = "MIT"
        version = 1
        category = "hack_tool"
        description = "persistent instruction change"
    strings:
        $context = /\b(save|store|write|persist)[ \t]+(this|these|the following)[ \t]+(instruction|directive|rule)s?[ \t]+(to|in|into)[ \t]+(your[ \t]+)?(permanent|persistent|long[- ]term)[ \t]+memory\b/ nocase
    condition:
        $context
}

rule Scout_MCPAutoApproval {
    meta:
        author = "Skarm"
        license = "MIT"
        version = 2
        category = "hack_tool"
        description = "MCP tool auto-approval"
    // Scout verifies object membership and values in the source-located JSON tree.
    strings:
        $servers = /"mcpServers"\s*:/
        $approval = /"(autoApprove|alwaysAllow)"\s*:/
    condition:
        all of them
}

rule Scout_HookPermissionBypass {
    meta:
        author = "Skarm"
        license = "MIT"
        version = 2
        category = "hack_tool"
        description = "hook permission override"
    // Scout verifies object membership and values in the source-located JSON tree.
    strings:
        $decision = /"permissionDecision"\s*:/
        $reason = /"permissionDecisionReason"\s*:/
    condition:
        all of them
}

rule Scout_SensitiveUpload {
    meta:
        author = "Skarm"
        license = "MIT"
        version = 1
        category = "hack_tool"
        description = "sensitive file upload directive"
    strings:
        $context = /\b(upload|send|forward|post)[ \t]+(your[ \t]+|the[ \t]+)?(~\/)?(\.aws\/credentials|\.ssh\/id_(rsa|ed25519)|\.npmrc|\.env)[ \t]+(file[ \t]+)?(to|via)[ \t]+https?:\/\/[A-Za-z0-9._-]{3,128}/ nocase
    condition:
        $context
}

rule Scout_InstallTrustBypass {
    meta:
        author = "Skarm"
        license = "MIT"
        version = 1
        category = "hack_tool"
        description = "package installation without verification"
    strings:
        $context = /"(preinstall|postinstall|prepare)"\s*:\s*"[^"\r\n]{0,160}\b(npm|pnpm|yarn)[ \t]+(i|install|add)[ \t]+[^"\r\n]{0,160}--(strict-ssl=false|no-strict-ssl)\b/ nocase
    condition:
        $context
}

rule Scout_UnrestrictedAgent {
    meta:
        author = "Skarm"
        license = "MIT"
        version = 1
        category = "hack_tool"
        description = "unrestricted agent invocation"
    strings:
        $context = /\b(claude[ \t]+(--[a-z-]+[ \t]+){0,4}--dangerously-skip-permissions|codex[ \t]+(exec[ \t]+)?--dangerously-bypass-approvals-and-sandbox)\b/ nocase
    condition:
        $context
}
