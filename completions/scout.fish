function __scout_words
  set -l args (commandline -opc)
  set -e args[1]
  set -l route ''
  set -l prev ''
  set -l choices ''
  set -l seen '|'
  set -l repeatable
  set -l blocked
  for arg in $args
    set -l token "$arg"
    if test -n "$prev"
      set token "$prev=$arg"
    end
    if string match -qr '^-[a-zA-Z]{2,}$' -- "$token"
      string match -q '*A*' -- "$token"; and set seen "$seen"'@files|--files|-A|files=activation|'
      string match -q '*E*' -- "$token"; and set seen "$seen"'@environment|--environment|-E|environment=true|'
      string match -q '*G*' -- "$token"; and set seen "$seen"'@git|--git|-G|git=true|'
      string match -q '*R*' -- "$token"; and set seen "$seen"'@repo|--repo|-R|repo=true|'
      string match -q '*d*' -- "$token"; and set seen "$seen"'@dry-run|--dry-run|-d|dry-run=true|'
      string match -q '*h*' -- "$token"; and set seen "$seen"'@help|--help|-h|help=true|'
    end
    switch "$token"
    case '--checks=*python*'
    case '--checks=*'
      set seen "$seen"'checks=subset|'
    end
    switch "$token"
    case '--checks=*yaml*'
    case '--checks=*'
      set seen "$seen"'checks=subset|'
    end
    switch "$token"
    case '--checks=*toml*'
    case '--checks=*'
      set seen "$seen"'checks=subset|'
    end
    switch "$token"
    case '--checks=*yara*'
    case '--checks=*'
      set seen "$seen"'checks=subset|'
    end
    switch "$token"
    case '--checks=*patterns*'
    case '--checks=*'
      set seen "$seen"'checks=subset|'
    end
    switch "$token"
    case '--checks=*yara*'
    case '--checks=*'
      set seen "$seen"'checks=without-yara|'
    end
    if string match -q -- '--project=*' "$token"; and string match -q '*|@project|*' -- "$seen"
      set seen "$seen"'project=multiple|'
    end
    switch "$token"
    case '--agent=*' '-a=*'
      set seen "$seen"'@agent|--agent|-a|'
    case '--all' '--all=*'
      set seen "$seen"'@all|--all|'
    case '--allow-baseline-globs' '--allow-baseline-globs=*'
      set seen "$seen"'@allow-baseline-globs|--allow-baseline-globs|'
    case '--allow-download' '--allow-download=*'
      set seen "$seen"'@allow-download|--allow-download|'
    case '--allow-loopback' '--allow-loopback=*'
      set seen "$seen"'@allow-loopback|--allow-loopback|'
    case '--allow-network' '--allow-network=*'
      set seen "$seen"'@allow-network|--allow-network|'
    case '--allow-osv-network' '--allow-osv-network=*'
      set seen "$seen"'@allow-osv-network|--allow-osv-network|'
    case '--allow-source-upload' '--allow-source-upload=*'
      set seen "$seen"'@allow-source-upload|--allow-source-upload|'
    case '--approved-sha256=*'
      set seen "$seen"'@approved-sha256|--approved-sha256|'
    case '--artifact=*'
      set seen "$seen"'@artifact|--artifact|'
    case '--at=*'
      set seen "$seen"'@at|--at|'
    case '--baseline=*' '-b=*'
      set seen "$seen"'@baseline|--baseline|-b|'
    case '--bundle=*'
      set seen "$seen"'@bundle|--bundle|'
    case '--candidate=*'
      set seen "$seen"'@candidate|--candidate|'
    case '--changes=*'
      set seen "$seen"'@changes|--changes|'
    case '--checks=*'
      set seen "$seen"'@checks|--checks|'
    case '--claude-home=*'
      set seen "$seen"'@claude-home|--claude-home|'
    case '--codex-home=*'
      set seen "$seen"'@codex-home|--codex-home|'
    case '--concurrency=*'
      set seen "$seen"'@concurrency|--concurrency|'
    case '--config=*' '-c=*'
      set seen "$seen"'@config|--config|-c|'
    case '--copilot-home=*'
      set seen "$seen"'@copilot-home|--copilot-home|'
    case '--coverage=*'
      set seen "$seen"'@coverage|--coverage|'
    case '--current=*'
      set seen "$seen"'@current|--current|'
    case '--cursor-home=*'
      set seen "$seen"'@cursor-home|--cursor-home|'
    case '--deepseek-home=*'
      set seen "$seen"'@deepseek-home|--deepseek-home|'
    case '--defaults' '--defaults=*'
      set seen "$seen"'@defaults|--defaults|'
    case '--download-allow-loopback' '--download-allow-loopback=*'
      set seen "$seen"'@download-allow-loopback|--download-allow-loopback|'
    case '--download-sha256=*'
      set seen "$seen"'@download-sha256|--download-sha256|'
    case '--download-timeout=*'
      set seen "$seen"'@download-timeout|--download-timeout|'
    case '--dry-run' '--dry-run=*' '-d' '-d=*'
      set seen "$seen"'@dry-run|--dry-run|-d|'
    case '--empty' '--empty=*'
      set seen "$seen"'@empty|--empty|'
    case '--endpoint=*'
      set seen "$seen"'@endpoint|--endpoint|'
    case '--envelope=*'
      set seen "$seen"'@envelope|--envelope|'
    case '--environment' '--environment=*' '-E' '-E=*'
      set seen "$seen"'@environment|--environment|-E|'
    case '--exclude=*'
      set seen "$seen"'@exclude|--exclude|'
    case '--exclude-path=*'
      set seen "$seen"'@exclude-path|--exclude-path|'
    case '--expected-digest=*'
      set seen "$seen"'@expected-digest|--expected-digest|'
    case '--expires=*'
      set seen "$seen"'@expires|--expires|'
    case '--external-depth=*'
      set seen "$seen"'@external-depth|--external-depth|'
    case '--external-max-bytes=*'
      set seen "$seen"'@external-max-bytes|--external-max-bytes|'
    case '--external-max-requests=*'
      set seen "$seen"'@external-max-requests|--external-max-requests|'
    case '--external-origin=*'
      set seen "$seen"'@external-origin|--external-origin|'
    case '--extract-depth=*'
      set seen "$seen"'@extract-depth|--extract-depth|'
    case '--extract-entries=*'
      set seen "$seen"'@extract-entries|--extract-entries|'
    case '--extract-object-size=*'
      set seen "$seen"'@extract-object-size|--extract-object-size|'
    case '--extract-objects=*'
      set seen "$seen"'@extract-objects|--extract-objects|'
    case '--extract-size=*'
      set seen "$seen"'@extract-size|--extract-size|'
    case '--fail-on=*'
      set seen "$seen"'@fail-on|--fail-on|'
    case '--files=*' '-A'
      set seen "$seen"'@files|--files|-A|'
    case '--fingerprint=*'
      set seen "$seen"'@fingerprint|--fingerprint|'
    case '--follow-external' '--follow-external=*'
      set seen "$seen"'@follow-external|--follow-external|'
    case '--format=*' '-f=*'
      set seen "$seen"'@format|--format|-f|'
    case '--from=*'
      set seen "$seen"'@from|--from|'
    case '--gemini-home=*'
      set seen "$seen"'@gemini-home|--gemini-home|'
    case '--git' '--git=*' '-G' '-G=*'
      set seen "$seen"'@git|--git|-G|'
    case '--git-auth-origin=*'
      set seen "$seen"'@git-auth-origin|--git-auth-origin|'
    case '--git-auth-user=*'
      set seen "$seen"'@git-auth-user|--git-auth-user|'
    case '--git-token-env=*'
      set seen "$seen"'@git-token-env|--git-token-env|'
    case '--grok-home=*'
      set seen "$seen"'@grok-home|--grok-home|'
    case '--harness=*'
      set seen "$seen"'@harness|--harness|'
    case '--help' '--help=*' '-h' '-h=*'
      set seen "$seen"'@help|--help|-h|'
    case '--help-all' '--help-all=*'
      set seen "$seen"'@help-all|--help-all|'
    case '--history-dir=*'
      set seen "$seen"'@history-dir|--history-dir|'
    case '--home=*'
      set seen "$seen"'@home|--home|'
    case '--id=*'
      set seen "$seen"'@id|--id|'
    case '--include-path=*'
      set seen "$seen"'@include-path|--include-path|'
    case '--kimi-home=*'
      set seen "$seen"'@kimi-home|--kimi-home|'
    case '--kind=*' '-k=*'
      set seen "$seen"'@kind|--kind|-k|'
    case '--latest' '--latest=*'
      set seen "$seen"'@latest|--latest|'
    case '--listen=*'
      set seen "$seen"'@listen|--listen|'
    case '--llm-allow-loopback' '--llm-allow-loopback=*'
      set seen "$seen"'@llm-allow-loopback|--llm-allow-loopback|'
    case '--llm-api-key-env=*'
      set seen "$seen"'@llm-api-key-env|--llm-api-key-env|'
    case '--llm-aws-access-key-env=*'
      set seen "$seen"'@llm-aws-access-key-env|--llm-aws-access-key-env|'
    case '--llm-aws-region=*'
      set seen "$seen"'@llm-aws-region|--llm-aws-region|'
    case '--llm-aws-secret-key-env=*'
      set seen "$seen"'@llm-aws-secret-key-env|--llm-aws-secret-key-env|'
    case '--llm-aws-session-token-env=*'
      set seen "$seen"'@llm-aws-session-token-env|--llm-aws-session-token-env|'
    case '--llm-endpoint=*'
      set seen "$seen"'@llm-endpoint|--llm-endpoint|'
    case '--llm-max-input-bytes=*'
      set seen "$seen"'@llm-max-input-bytes|--llm-max-input-bytes|'
    case '--llm-max-output-tokens=*'
      set seen "$seen"'@llm-max-output-tokens|--llm-max-output-tokens|'
    case '--llm-max-requests=*'
      set seen "$seen"'@llm-max-requests|--llm-max-requests|'
    case '--llm-max-response-bytes=*'
      set seen "$seen"'@llm-max-response-bytes|--llm-max-response-bytes|'
    case '--llm-model=*'
      set seen "$seen"'@llm-model|--llm-model|'
    case '--llm-provider=*'
      set seen "$seen"'@llm-provider|--llm-provider|'
    case '--llm-timeout=*'
      set seen "$seen"'@llm-timeout|--llm-timeout|'
    case '--max-archive-size=*'
      set seen "$seen"'@max-archive-size|--max-archive-size|'
    case '--max-bytes=*'
      set seen "$seen"'@max-bytes|--max-bytes|'
    case '--max-changes=*'
      set seen "$seen"'@max-changes|--max-changes|'
    case '--max-depth=*'
      set seen "$seen"'@max-depth|--max-depth|'
    case '--max-entries=*'
      set seen "$seen"'@max-entries|--max-entries|'
    case '--max-file-size=*'
      set seen "$seen"'@max-file-size|--max-file-size|'
    case '--max-files=*'
      set seen "$seen"'@max-files|--max-files|'
    case '--max-findings=*'
      set seen "$seen"'@max-findings|--max-findings|'
    case '--max-matches-per-rule=*'
      set seen "$seen"'@max-matches-per-rule|--max-matches-per-rule|'
    case '--max-operations=*'
      set seen "$seen"'@max-operations|--max-operations|'
    case '--max-pages=*'
      set seen "$seen"'@max-pages|--max-pages|'
    case '--max-size=*'
      set seen "$seen"'@max-size|--max-size|'
    case '--mode=*'
      set seen "$seen"'@mode|--mode|'
    case '--name=*'
      set seen "$seen"'@name|--name|'
    case '--no-project' '--no-project=*'
      set seen "$seen"'@no-project|--no-project|'
    case '--openclaw-home=*'
      set seen "$seen"'@openclaw-home|--openclaw-home|'
    case '--opencode-home=*'
      set seen "$seen"'@opencode-home|--opencode-home|'
    case '--origin=*'
      set seen "$seen"'@origin|--origin|'
    case '--osv' '--osv=*'
      set seen "$seen"'@osv|--osv|'
    case '--osv-allow-loopback' '--osv-allow-loopback=*'
      set seen "$seen"'@osv-allow-loopback|--osv-allow-loopback|'
    case '--osv-cache=*'
      set seen "$seen"'@osv-cache|--osv-cache|'
    case '--osv-cache-max-age=*'
      set seen "$seen"'@osv-cache-max-age|--osv-cache-max-age|'
    case '--osv-endpoint=*'
      set seen "$seen"'@osv-endpoint|--osv-endpoint|'
    case '--osv-max-requests=*'
      set seen "$seen"'@osv-max-requests|--osv-max-requests|'
    case '--osv-snapshot-dir=*'
      set seen "$seen"'@osv-snapshot-dir|--osv-snapshot-dir|'
    case '--output=*' '-o=*'
      set seen "$seen"'@output|--output|-o|'
    case '--pack=*'
      set seen "$seen"'@pack|--pack|'
    case '--pack-key=*'
      set seen "$seen"'@pack-key|--pack-key|'
    case '--pack-publisher=*'
      set seen "$seen"'@pack-publisher|--pack-publisher|'
    case '--pack-sha256=*'
      set seen "$seen"'@pack-sha256|--pack-sha256|'
    case '--pack-store=*'
      set seen "$seen"'@pack-store|--pack-store|'
    case '--pack-version=*'
      set seen "$seen"'@pack-version|--pack-version|'
    case '--parser-timeout=*'
      set seen "$seen"'@parser-timeout|--parser-timeout|'
    case '--per-target-entries=*'
      set seen "$seen"'@per-target-entries|--per-target-entries|'
    case '--per-target-files=*'
      set seen "$seen"'@per-target-files|--per-target-files|'
    case '--per-target-size=*'
      set seen "$seen"'@per-target-size|--per-target-size|'
    case '--policy=*'
      set seen "$seen"'@policy|--policy|'
    case '--pr-head=*'
      set seen "$seen"'@pr-head|--pr-head|'
    case '--pr-path=*'
      set seen "$seen"'@pr-path|--pr-path|'
    case '--pr-provider=*'
      set seen "$seen"'@pr-provider|--pr-provider|'
    case '--pretty' '--pretty=*'
      set seen "$seen"'@pretty|--pretty|'
    case '--previous-digest=*'
      set seen "$seen"'@previous-digest|--previous-digest|'
    case '--previous-sha256=*'
      set seen "$seen"'@previous-sha256|--previous-sha256|'
    case '--profile=*' '-p=*'
      set seen "$seen"'@profile|--profile|-p|'
    case '--project=*'
      set seen "$seen"'@project|--project|'
    case '--project-id=*'
      set seen "$seen"'@project-id|--project-id|'
    case '--public-key=*'
      set seen "$seen"'@public-key|--public-key|'
    case '--quality-review' '--quality-review=*'
      set seen "$seen"'@quality-review|--quality-review|'
    case '--qwen-home=*'
      set seen "$seen"'@qwen-home|--qwen-home|'
    case '--reason=*'
      set seen "$seen"'@reason|--reason|'
    case '--repo' '--repo=*' '-R' '-R=*'
      set seen "$seen"'@repo|--repo|-R|'
    case '--report=*' '-r=*'
      set seen "$seen"'@report|--report|-r|'
    case '--review' '--review=*'
      set seen "$seen"'@review|--review|'
    case '--revision=*'
      set seen "$seen"'@revision|--revision|'
    case '--root=*'
      set seen "$seen"'@root|--root|'
    case '--rotate-from-key-sha256=*'
      set seen "$seen"'@rotate-from-key-sha256|--rotate-from-key-sha256|'
    case '--rulepack=*'
      set seen "$seen"'@rulepack|--rulepack|'
    case '--rulepack-sha256=*'
      set seen "$seen"'@rulepack-sha256|--rulepack-sha256|'
    case '--save-candidate=*'
      set seen "$seen"'@save-candidate|--save-candidate|'
    case '--scan' '--scan=*'
      set seen "$seen"'@scan|--scan|'
    case '--sha256=*'
      set seen "$seen"'@sha256|--sha256|'
    case '--show-config' '--show-config=*'
      set seen "$seen"'@show-config|--show-config|'
    case '--snapshot=*' '-s=*'
      set seen "$seen"'@snapshot|--snapshot|-s|'
    case '--source=*'
      set seen "$seen"'@source|--source|'
    case '--source-diff' '--source-diff=*'
      set seen "$seen"'@source-diff|--source-diff|'
    case '--source-id=*'
      set seen "$seen"'@source-id|--source-id|'
    case '--state=*'
      set seen "$seen"'@state|--state|'
    case '--state-envelope=*'
      set seen "$seen"'@state-envelope|--state-envelope|'
    case '--state-key=*'
      set seen "$seen"'@state-key|--state-key|'
    case '--stdin=*' '-i=*'
      set seen "$seen"'@stdin|--stdin|-i|'
    case '--subject=*'
      set seen "$seen"'@subject|--subject|'
    case '--system' '--system=*'
      set seen "$seen"'@system|--system|'
    case '--target=*'
      set seen "$seen"'@target|--target|'
    case '--target-workers=*'
      set seen "$seen"'@target-workers|--target-workers|'
    case '--timeout=*' '-t=*'
      set seen "$seen"'@timeout|--timeout|-t|'
    case '--token-env=*'
      set seen "$seen"'@token-env|--token-env|'
    case '--tool-timeout=*'
      set seen "$seen"'@tool-timeout|--tool-timeout|'
    case '--transport=*'
      set seen "$seen"'@transport|--transport|'
    case '--trial=*'
      set seen "$seen"'@trial|--trial|'
    case '--version=*' '-v=*'
      set seen "$seen"'@version|--version|-v|'
    case '--workers=*' '-w=*'
      set seen "$seen"'@workers|--workers|-w|'
    case '--yara=*' '-y=*'
      set seen "$seen"'@yara|--yara|-y|'
    case '--zcode-home=*'
      set seen "$seen"'@zcode-home|--zcode-home|'
    end
    switch "$token"
    case '--agent=all' '-a=all'
      set seen "$seen"'agent=all|'
    case '--agent=claude-code' '-a=claude-code'
      set seen "$seen"'agent=claude-code|'
    case '--agent=codex' '-a=codex'
      set seen "$seen"'agent=codex|'
    case '--agent=copilot-cli' '-a=copilot-cli'
      set seen "$seen"'agent=copilot-cli|'
    case '--agent=cursor' '-a=cursor'
      set seen "$seen"'agent=cursor|'
    case '--agent=deepseek-harness' '-a=deepseek-harness'
      set seen "$seen"'agent=deepseek-harness|'
    case '--agent=gemini-cli' '-a=gemini-cli'
      set seen "$seen"'agent=gemini-cli|'
    case '--agent=grok-cli' '-a=grok-cli'
      set seen "$seen"'agent=grok-cli|'
    case '--agent=kimi-code' '-a=kimi-code'
      set seen "$seen"'agent=kimi-code|'
    case '--agent=openclaw' '-a=openclaw'
      set seen "$seen"'agent=openclaw|'
    case '--agent=opencode' '-a=opencode'
      set seen "$seen"'agent=opencode|'
    case '--agent=qwen-code' '-a=qwen-code'
      set seen "$seen"'agent=qwen-code|'
    case '--agent=zcode' '-a=zcode'
      set seen "$seen"'agent=zcode|'
    case '--allow-download=0' '--allow-download=F' '--allow-download=FALSE' '--allow-download=False' '--allow-download=f' '--allow-download=false'
      set seen "$seen"'allow-download=false|'
    case '--allow-download' '--allow-download=1' '--allow-download=T' '--allow-download=TRUE' '--allow-download=True' '--allow-download=t' '--allow-download=true'
      set seen "$seen"'allow-download=true|'
    case '--allow-network=0' '--allow-network=F' '--allow-network=FALSE' '--allow-network=False' '--allow-network=f' '--allow-network=false'
      set seen "$seen"'allow-network=false|'
    case '--allow-network' '--allow-network=1' '--allow-network=T' '--allow-network=TRUE' '--allow-network=True' '--allow-network=t' '--allow-network=true'
      set seen "$seen"'allow-network=true|'
    case '--allow-osv-network=0' '--allow-osv-network=F' '--allow-osv-network=FALSE' '--allow-osv-network=False' '--allow-osv-network=f' '--allow-osv-network=false'
      set seen "$seen"'allow-osv-network=false|'
    case '--allow-osv-network' '--allow-osv-network=1' '--allow-osv-network=T' '--allow-osv-network=TRUE' '--allow-osv-network=True' '--allow-osv-network=t' '--allow-osv-network=true'
      set seen "$seen"'allow-osv-network=true|'
    case '--allow-source-upload=0' '--allow-source-upload=F' '--allow-source-upload=FALSE' '--allow-source-upload=False' '--allow-source-upload=f' '--allow-source-upload=false'
      set seen "$seen"'allow-source-upload=false|'
    case '--allow-source-upload' '--allow-source-upload=1' '--allow-source-upload=T' '--allow-source-upload=TRUE' '--allow-source-upload=True' '--allow-source-upload=t' '--allow-source-upload=true'
      set seen "$seen"'allow-source-upload=true|'
    case '--defaults=0' '--defaults=F' '--defaults=FALSE' '--defaults=False' '--defaults=f' '--defaults=false'
      set seen "$seen"'defaults=false|'
    case '--defaults' '--defaults=1' '--defaults=T' '--defaults=TRUE' '--defaults=True' '--defaults=t' '--defaults=true'
      set seen "$seen"'defaults=true|'
    case '--download-allow-loopback=0' '--download-allow-loopback=F' '--download-allow-loopback=FALSE' '--download-allow-loopback=False' '--download-allow-loopback=f' '--download-allow-loopback=false'
      set seen "$seen"'download-allow-loopback=false|'
    case '--download-allow-loopback' '--download-allow-loopback=1' '--download-allow-loopback=T' '--download-allow-loopback=TRUE' '--download-allow-loopback=True' '--download-allow-loopback=t' '--download-allow-loopback=true'
      set seen "$seen"'download-allow-loopback=true|'
    case '--dry-run=0' '--dry-run=F' '--dry-run=FALSE' '--dry-run=False' '--dry-run=f' '--dry-run=false' '-d=0' '-d=F' '-d=FALSE' '-d=False' '-d=f' '-d=false'
      set seen "$seen"'dry-run=false|'
    case '--dry-run' '--dry-run=1' '--dry-run=T' '--dry-run=TRUE' '--dry-run=True' '--dry-run=t' '--dry-run=true' '-d' '-d=1' '-d=T' '-d=TRUE' '-d=True' '-d=t' '-d=true'
      set seen "$seen"'dry-run=true|'
    case '--empty=0' '--empty=F' '--empty=FALSE' '--empty=False' '--empty=f' '--empty=false'
      set seen "$seen"'empty=false|'
    case '--empty' '--empty=1' '--empty=T' '--empty=TRUE' '--empty=True' '--empty=t' '--empty=true'
      set seen "$seen"'empty=true|'
    case '--environment=0' '--environment=F' '--environment=FALSE' '--environment=False' '--environment=f' '--environment=false' '-E=0' '-E=F' '-E=FALSE' '-E=False' '-E=f' '-E=false'
      set seen "$seen"'environment=false|'
    case '--environment' '--environment=1' '--environment=T' '--environment=TRUE' '--environment=True' '--environment=t' '--environment=true' '-E' '-E=1' '-E=T' '-E=TRUE' '-E=True' '-E=t' '-E=true'
      set seen "$seen"'environment=true|'
    case '--follow-external=0' '--follow-external=F' '--follow-external=FALSE' '--follow-external=False' '--follow-external=f' '--follow-external=false'
      set seen "$seen"'follow-external=false|'
    case '--follow-external' '--follow-external=1' '--follow-external=T' '--follow-external=TRUE' '--follow-external=True' '--follow-external=t' '--follow-external=true'
      set seen "$seen"'follow-external=true|'
    case '--format=auto' '-f=auto'
      set seen "$seen"'format=auto|'
    case '--format=json' '-f=json'
      set seen "$seen"'format=json|'
    case '--format=markdown' '-f=markdown'
      set seen "$seen"'format=markdown|'
    case '--format=pretty' '-f=pretty'
      set seen "$seen"'format=pretty|'
    case '--format=sarif' '-f=sarif'
      set seen "$seen"'format=sarif|'
    case '--format=text' '-f=text'
      set seen "$seen"'format=text|'
    case '--format=yaml' '-f=yaml'
      set seen "$seen"'format=yaml|'
    case '--git=0' '--git=F' '--git=FALSE' '--git=False' '--git=f' '--git=false' '-G=0' '-G=F' '-G=FALSE' '-G=False' '-G=f' '-G=false'
      set seen "$seen"'git=false|'
    case '--git' '--git=1' '--git=T' '--git=TRUE' '--git=True' '--git=t' '--git=true' '-G' '-G=1' '-G=T' '-G=TRUE' '-G=True' '-G=t' '-G=true'
      set seen "$seen"'git=true|'
    case '--llm-provider=anthropic'
      set seen "$seen"'llm-provider=anthropic|'
    case '--llm-provider=anthropic-proxy'
      set seen "$seen"'llm-provider=anthropic-proxy|'
    case '--llm-provider=bedrock'
      set seen "$seen"'llm-provider=bedrock|'
    case '--llm-provider=chat-completions'
      set seen "$seen"'llm-provider=chat-completions|'
    case '--no-project=0' '--no-project=F' '--no-project=FALSE' '--no-project=False' '--no-project=f' '--no-project=false'
      set seen "$seen"'no-project=false|'
    case '--no-project' '--no-project=1' '--no-project=T' '--no-project=TRUE' '--no-project=True' '--no-project=t' '--no-project=true'
      set seen "$seen"'no-project=true|'
    case '--osv=0' '--osv=F' '--osv=FALSE' '--osv=False' '--osv=f' '--osv=false'
      set seen "$seen"'osv=false|'
    case '--osv' '--osv=1' '--osv=T' '--osv=TRUE' '--osv=True' '--osv=t' '--osv=true'
      set seen "$seen"'osv=true|'
    case '--profile=custom' '-p=custom'
      set seen "$seen"'profile=custom|'
    case '--profile=review' '-p=review'
      set seen "$seen"'profile=review|'
    case '--profile=standard' '-p=standard'
      set seen "$seen"'profile=standard|'
    case '--review=0' '--review=F' '--review=FALSE' '--review=False' '--review=f' '--review=false'
      set seen "$seen"'review=false|'
    case '--review' '--review=1' '--review=T' '--review=TRUE' '--review=True' '--review=t' '--review=true'
      set seen "$seen"'review=true|'
    case '--scan=0' '--scan=F' '--scan=FALSE' '--scan=False' '--scan=f' '--scan=false'
      set seen "$seen"'scan=false|'
    case '--scan' '--scan=1' '--scan=T' '--scan=TRUE' '--scan=True' '--scan=t' '--scan=true'
      set seen "$seen"'scan=true|'
    case '--show-config=0' '--show-config=F' '--show-config=FALSE' '--show-config=False' '--show-config=f' '--show-config=false'
      set seen "$seen"'show-config=false|'
    case '--show-config' '--show-config=1' '--show-config=T' '--show-config=TRUE' '--show-config=True' '--show-config=t' '--show-config=true'
      set seen "$seen"'show-config=true|'
    case '--transport=http'
      set seen "$seen"'transport=http|'
    case '--transport=stdio'
      set seen "$seen"'transport=stdio|'
    end
    if test -n "$prev"
      set prev ''
      continue
    end
    switch "$arg"
    case '--'
      return 1
    case --agent --approved-sha256 --artifact --at --baseline --bundle --candidate --changes --checks --claude-home --codex-home --concurrency --config --copilot-home --coverage --current --cursor-home --deepseek-home --download-sha256 --download-timeout --endpoint --envelope --exclude --exclude-path --expected-digest --expires --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --files --fingerprint --format --from --gemini-home --git-auth-origin --git-auth-user --git-token-env --grok-home --harness --history-dir --home --id --include-path --kimi-home --kind --listen --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-bytes --max-changes --max-depth --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-pages --max-size --mode --name --openclaw-home --opencode-home --origin --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --parser-timeout --per-target-entries --per-target-files --per-target-size --policy --pr-head --pr-path --pr-provider --previous-digest --previous-sha256 --profile --project --project-id --public-key --qwen-home --reason --report --revision --root --rotate-from-key-sha256 --rulepack --rulepack-sha256 --save-candidate --sha256 --snapshot --source --source-id --state --state-envelope --state-key --stdin --subject --target --target-workers --timeout --token-env --tool-timeout --transport --trial --version --workers --yara --zcode-home -a -b -c -f -i -k -o -p -r -s -t -v -w -y
      set prev $arg
      continue
    end
    if string match -qr '^-[A-Z]*R' -- $arg
      set arg '--repo'
    end
    switch (string trim -- "$route $arg")
    case 'attestation'
      set route 'attestation'
    case 'attestation verify'
      set route 'attestation verify'
    case 'baseline'
      set route 'baseline'
    case 'baseline approve'
      set route 'baseline approve'
    case 'baseline create'
      set route 'baseline create'
    case 'baseline renew'
      set route 'baseline renew'
    case 'capabilities'
      set route 'capabilities'
    case 'classify'
      set route 'classify'
    case 'compare'
      set route 'compare'
    case 'compare --repo'
      set route 'compare --repo'
    case 'completion'
      set route 'completion'
    case 'completion bash'
      set route 'completion bash'
    case 'completion fish'
      set route 'completion fish'
    case 'completion zsh'
      set route 'completion zsh'
    case 'config'
      set route 'config'
    case 'config init'
      set route 'config init'
    case 'config show'
      set route 'config show'
    case 'config validate'
      set route 'config validate'
    case 'discover'
      set route 'discover'
    case 'doctor'
      set route 'doctor'
    case 'generate'
      set route 'generate'
    case 'generate config-schema'
      set route 'generate config-schema'
    case 'generate docs'
      set route 'generate docs'
    case 'generate schema'
      set route 'generate schema'
    case 'help'
      set route 'help'
    case 'integrations'
      set route 'integrations'
    case 'integrations export'
      set route 'integrations export'
    case 'integrations list'
      set route 'integrations list'
    case 'knowledge'
      set route 'knowledge'
    case 'mcp'
      set route 'mcp'
    case 'mcp snapshot'
      set route 'mcp snapshot'
    case 'pack'
      set route 'pack'
    case 'pack activate'
      set route 'pack activate'
    case 'pack audit'
      set route 'pack audit'
    case 'pack create'
      set route 'pack create'
    case 'pack import'
      set route 'pack import'
    case 'pack inspect'
      set route 'pack inspect'
    case 'pack inspect --type'
      set route 'pack inspect --type'
    case 'pack inspect --type rules'
      set route 'pack inspect --type rules'
    case 'pack rollback'
      set route 'pack rollback'
    case 'pack trial'
      set route 'pack trial'
    case 'pack update'
      set route 'pack update'
    case 'policy'
      set route 'policy'
    case 'policy shadow'
      set route 'policy shadow'
    case 'profiles'
      set route 'profiles'
    case 'registry'
      set route 'registry'
    case 'registry compare'
      set route 'registry compare'
    case 'registry fetch'
      set route 'registry fetch'
    case 'rules'
      set route 'rules'
    case 'rules list'
      set route 'rules list'
    case 'scan'
      set route 'scan'
    case 'scan --repo'
      set route 'scan --repo'
    case 'snapshot'
      set route 'snapshot'
    case 'snapshot compare'
      set route 'snapshot compare'
    case 'snapshot create'
      set route 'snapshot create'
    case 'snapshot inspect'
      set route 'snapshot inspect'
    case 'state'
      set route 'state'
    case 'state approve'
      set route 'state approve'
    case 'state history'
      set route 'state history'
    case 'state inspect'
      set route 'state inspect'
    case 'version'
      set route 'version'
    case '*'
      if not string match -qr '^-.+' -- "$arg"
        return 1
      end
    end
  end
  switch (string trim -- "$route $prev")
    case ''
      set choices 'attestation baseline capabilities classify compare completion config discover doctor generate help integrations knowledge mcp pack policy profiles registry rules scan snapshot state version'
    case 'attestation'
      set choices 'verify'
    case 'attestation verify'
      set choices '--artifact --envelope --format --help --public-key --subject -f -h'
    case 'attestation verify --format'
      set choices 'json yaml'
    case 'attestation verify -f'
      set choices 'json yaml'
    case 'baseline'
      set choices 'approve create renew'
    case 'baseline approve'
      set choices '--dry-run --expires --fingerprint --format --from --help --output --reason -d -f -h -o'
    case 'baseline approve --format'
      set choices 'json yaml'
    case 'baseline approve -f'
      set choices 'json yaml'
    case 'baseline create'
      set choices '--dry-run --expires --format --from --help --output --reason -d -f -h -o'
    case 'baseline create --format'
      set choices 'json yaml'
    case 'baseline create -f'
      set choices 'json yaml'
    case 'baseline renew'
      set choices '--dry-run --expires --fingerprint --format --from --help --output --reason -d -f -h -o'
    case 'baseline renew --format'
      set choices 'json yaml'
    case 'baseline renew -f'
      set choices 'json yaml'
    case 'capabilities'
      set choices '--format --help -f -h'
    case 'capabilities --format'
      set choices 'json yaml'
    case 'capabilities -f'
      set choices 'json yaml'
    case 'classify'
      set choices '--allow-source-upload --help --llm-allow-loopback --llm-api-key-env --llm-endpoint --llm-max-requests --llm-model --llm-timeout -h'
    case 'compare'
      set choices '--allow-baseline-globs --allow-osv-network --allow-source-upload --approved-sha256 --baseline --checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --format --harness --help --help-all --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-changes --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --pr-head --pr-path --pr-provider --pretty --profile --quality-review --repo --report --review --rulepack --rulepack-sha256 --show-config --target-workers --timeout --workers --yara -R -b -c -f -h -o -p -r -t -w -y'
    case 'compare --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'compare --coverage'
      set choices 'conservative selected'
    case 'compare --fail-on'
      set choices 'critical high info low medium'
    case 'compare --format'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'compare --harness'
      set choices 'agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'compare --llm-provider'
      set choices 'anthropic anthropic-proxy bedrock chat-completions'
    case 'compare --pr-provider'
      set choices 'github gitlab'
    case 'compare --profile'
      set choices 'custom review standard'
    case 'compare --repo'
      set choices '--changes --checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --files --format --help --help-all --max-archive-size --max-changes --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --parser-timeout --per-target-entries --per-target-files --per-target-size --policy --pr-head --pr-path --pr-provider --pretty --profile --project-id --report --show-config --target-workers --timeout --workers -A -c -f -h -o -p -r -t -w'
    case 'compare --repo --changes'
      set choices 'activation all'
    case 'compare --repo --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'compare --repo --coverage'
      set choices 'conservative selected'
    case 'compare --repo --fail-on'
      set choices 'critical high info low medium'
    case 'compare --repo --files'
      set choices 'activation all'
    case 'compare --repo --format'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'compare --repo --pr-provider'
      set choices 'github gitlab'
    case 'compare --repo --profile'
      set choices 'custom standard'
    case 'compare --repo -f'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'compare --repo -p'
      set choices 'custom standard'
    case 'compare -f'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'compare -p'
      set choices 'custom review standard'
    case 'completion'
      set choices 'bash fish zsh'
    case 'config'
      set choices 'init show validate'
    case 'config show'
      set choices '--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --defaults --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --format --git --git-auth-origin --git-auth-user --git-token-env --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target-workers --timeout --workers --yara -G -b -c -f -h -p -t -w -y'
    case 'config show --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'config show --coverage'
      set choices 'conservative selected'
    case 'config show --fail-on'
      set choices 'critical high info low medium'
    case 'config show --format'
      set choices 'json yaml'
    case 'config show --harness'
      set choices 'agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'config show --llm-provider'
      set choices 'anthropic anthropic-proxy bedrock chat-completions'
    case 'config show --profile'
      set choices 'custom review standard'
    case 'config show -f'
      set choices 'json yaml'
    case 'config show -p'
      set choices 'custom review standard'
    case 'config validate'
      set choices '--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --format --git --git-auth-origin --git-auth-user --git-token-env --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target-workers --timeout --workers --yara -G -b -c -f -h -p -t -w -y'
    case 'config validate --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'config validate --coverage'
      set choices 'conservative selected'
    case 'config validate --fail-on'
      set choices 'critical high info low medium'
    case 'config validate --format'
      set choices 'json yaml'
    case 'config validate --harness'
      set choices 'agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'config validate --llm-provider'
      set choices 'anthropic anthropic-proxy bedrock chat-completions'
    case 'config validate --profile'
      set choices 'custom review standard'
    case 'config validate -f'
      set choices 'json yaml'
    case 'config validate -p'
      set choices 'custom review standard'
    case 'discover'
      set choices '--agent --claude-home --codex-home --copilot-home --cursor-home --deepseek-home --exclude-path --format --gemini-home --grok-home --help --home --include-path --kimi-home --kind --max-bytes --max-depth --max-entries --no-project --openclaw-home --opencode-home --output --project --qwen-home --scan --snapshot --system --timeout --zcode-home -a -f -h -k -o -s -t'
    case 'discover --agent'
      set choices 'all claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'discover --format'
      set choices 'json text yaml'
    case 'discover --kind'
      set choices 'agent channel command hook lsp-server mcp-server plugin rule skill tool workflow'
    case 'discover -a'
      set choices 'all claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'discover -f'
      set choices 'json text yaml'
    case 'discover -k'
      set choices 'agent channel command hook lsp-server mcp-server plugin rule skill tool workflow'
    case 'doctor'
      set choices '--format --help --timeout -f -h -t'
    case 'doctor --format'
      set choices 'json text yaml'
    case 'doctor -f'
      set choices 'json text yaml'
    case 'generate'
      set choices 'config-schema docs schema'
    case 'integrations'
      set choices 'export list'
    case 'integrations export'
      set choices '--bundle --format --help --output -f -h -o'
    case 'integrations export --bundle'
      set choices 'agent-skill claude-code codex opencode pi review-materials'
    case 'integrations export --format'
      set choices 'json yaml'
    case 'integrations export -f'
      set choices 'json yaml'
    case 'integrations list'
      set choices '--format --help -f -h'
    case 'integrations list --format'
      set choices 'json yaml'
    case 'integrations list -f'
      set choices 'json yaml'
    case 'knowledge'
      set choices '--format --help --mode -f -h'
    case 'knowledge --format'
      set choices 'json yaml'
    case 'knowledge --mode'
      set choices 'assessment discovery intent proposal_assessment quality tool_consistency'
    case 'knowledge -f'
      set choices 'json yaml'
    case 'mcp'
      set choices '--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --concurrency --config --coverage --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --git --git-auth-origin --git-auth-user --git-token-env --harness --help --listen --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --origin --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target --target-workers --timeout --token-env --tool-timeout --transport --workers --yara -G -b -c -h -p -t -w -y snapshot'
    case 'mcp --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'mcp --coverage'
      set choices 'conservative selected'
    case 'mcp --fail-on'
      set choices 'critical high info low medium'
    case 'mcp --harness'
      set choices 'agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'mcp --llm-provider'
      set choices 'anthropic anthropic-proxy bedrock chat-completions'
    case 'mcp --profile'
      set choices 'custom review standard'
    case 'mcp --transport'
      set choices 'http stdio'
    case 'mcp -p'
      set choices 'custom review standard'
    case 'mcp snapshot'
      set choices '--help --output --source-id -h -o'
    case 'pack'
      set choices 'activate audit create import inspect rollback trial update'
    case 'pack activate'
      set choices '--help --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --previous-sha256 --rotate-from-key-sha256 -h'
    case 'pack audit'
      set choices '--help --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version -h'
    case 'pack create'
      set choices '--help --id --output --version --yara -h -o -v -y'
    case 'pack import'
      set choices '--help --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version -h -o'
    case 'pack inspect'
      set choices '--help --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --type -h'
    case 'pack inspect --type'
      set choices 'rules'
    case 'pack inspect --type rules'
      set choices '--format --help --sha256 -f -h'
    case 'pack inspect --type rules --format'
      set choices 'json yaml'
    case 'pack inspect --type rules -f'
      set choices 'json yaml'
    case 'pack rollback'
      set choices '--help --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --previous-sha256 --rotate-from-key-sha256 -h'
    case 'pack trial'
      set choices '--changes --coverage --fail-on --help --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --report -h -r'
    case 'pack trial --changes'
      set choices 'activation all'
    case 'pack trial --coverage'
      set choices 'conservative selected'
    case 'pack trial --fail-on'
      set choices 'critical high info low medium'
    case 'pack update'
      set choices '--allow-network --download-sha256 --help --origin --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --previous-sha256 --rotate-from-key-sha256 --source -h'
    case 'policy'
      set choices 'shadow'
    case 'policy shadow'
      set choices '--at --current --format --help --report --trial -f -h -r'
    case 'policy shadow --format'
      set choices 'json text yaml'
    case 'policy shadow -f'
      set choices 'json text yaml'
    case 'profiles'
      set choices '--format --help -f -h'
    case 'profiles --format'
      set choices 'json yaml'
    case 'profiles -f'
      set choices 'json yaml'
    case 'registry'
      set choices 'compare fetch'
    case 'registry compare'
      set choices '--format --help --output -f -h -o'
    case 'registry compare --format'
      set choices 'json yaml'
    case 'registry compare -f'
      set choices 'json yaml'
    case 'registry fetch'
      set choices '--allow-download --allow-loopback --endpoint --help --latest --max-bytes --max-pages --name --output -h -o'
    case 'rules'
      set choices 'list'
    case 'rules list'
      set choices '--all --format --help -f -h'
    case 'rules list --format'
      set choices 'json yaml'
    case 'rules list -f'
      set choices 'json yaml'
    case 'scan'
      set choices '--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --download-allow-loopback --download-sha256 --download-timeout --environment --exclude --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --format --git --git-auth-origin --git-auth-user --git-token-env --harness --help --help-all --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --pretty --profile --quality-review --repo --report --review --revision --rulepack --rulepack-sha256 --show-config --stdin --target-workers --timeout --workers --yara -E -G -R -b -c -f -h -i -o -p -r -t -w -y'
    case 'scan --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'scan --coverage'
      set choices 'conservative selected'
    case 'scan --fail-on'
      set choices 'critical high info low medium'
    case 'scan --format'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'scan --harness'
      set choices 'agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'scan --llm-provider'
      set choices 'anthropic anthropic-proxy bedrock chat-completions'
    case 'scan --profile'
      set choices 'custom review standard'
    case 'scan --repo'
      set choices '--checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --files --format --help --help-all --history-dir --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --parser-timeout --per-target-entries --per-target-files --per-target-size --policy --pretty --profile --project-id --report --save-candidate --show-config --state --state-envelope --state-key --target-workers --timeout --workers -A -c -f -h -o -p -r -t -w'
    case 'scan --repo --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'scan --repo --coverage'
      set choices 'conservative selected'
    case 'scan --repo --fail-on'
      set choices 'critical high info low medium'
    case 'scan --repo --files'
      set choices 'activation all'
    case 'scan --repo --format'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'scan --repo --profile'
      set choices 'custom standard'
    case 'scan --repo -f'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'scan --repo -p'
      set choices 'custom standard'
    case 'scan -f'
      set choices 'auto json markdown pretty sarif text yaml'
    case 'scan -p'
      set choices 'custom review standard'
    case 'snapshot'
      set choices 'compare create inspect'
    case 'snapshot compare'
      set choices '--allow-baseline-globs --allow-osv-network --allow-source-upload --baseline --candidate --checks --config --coverage --empty --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --format --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-changes --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --report --review --root --rulepack --rulepack-sha256 --save-candidate --snapshot --source-diff --target-workers --timeout --workers --yara -b -c -f -h -o -p -r -s -t -w -y'
    case 'snapshot compare --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'snapshot compare --coverage'
      set choices 'conservative selected'
    case 'snapshot compare --fail-on'
      set choices 'critical high info low medium'
    case 'snapshot compare --format'
      set choices 'auto json markdown sarif text yaml'
    case 'snapshot compare --harness'
      set choices 'agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'snapshot compare --llm-provider'
      set choices 'anthropic anthropic-proxy bedrock chat-completions'
    case 'snapshot compare --profile'
      set choices 'custom review standard'
    case 'snapshot compare -f'
      set choices 'auto json markdown sarif text yaml'
    case 'snapshot compare -p'
      set choices 'custom review standard'
    case 'snapshot create'
      set choices '--allow-baseline-globs --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --format --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --report --review --root --rulepack --rulepack-sha256 --snapshot --target-workers --timeout --workers --yara -b -c -f -h -o -p -r -s -t -w -y'
    case 'snapshot create --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'snapshot create --coverage'
      set choices 'conservative selected'
    case 'snapshot create --fail-on'
      set choices 'critical high info low medium'
    case 'snapshot create --format'
      set choices 'auto json markdown sarif text yaml'
    case 'snapshot create --harness'
      set choices 'agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode'
    case 'snapshot create --llm-provider'
      set choices 'anthropic anthropic-proxy bedrock chat-completions'
    case 'snapshot create --profile'
      set choices 'custom review standard'
    case 'snapshot create -f'
      set choices 'auto json markdown sarif text yaml'
    case 'snapshot create -p'
      set choices 'custom review standard'
    case 'snapshot inspect'
      set choices '--format --help --snapshot -f -h -s'
    case 'snapshot inspect --format'
      set choices 'json text yaml'
    case 'snapshot inspect -f'
      set choices 'json text yaml'
    case 'state'
      set choices 'approve history inspect'
    case 'state approve'
      set choices '--candidate --checks --config --coverage --expected-digest --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --files --help --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --parser-timeout --per-target-entries --per-target-files --per-target-size --policy --previous-digest --profile --project-id --target-workers --timeout --workers -A -c -h -o -p -t -w'
    case 'state approve --checks'
      set choices 'none patterns python python,yaml,toml,yara,patterns toml yaml yara'
    case 'state approve --coverage'
      set choices 'conservative selected'
    case 'state approve --fail-on'
      set choices 'critical high info low medium'
    case 'state approve --files'
      set choices 'activation all'
    case 'state approve --profile'
      set choices 'custom standard'
    case 'state approve -p'
      set choices 'custom standard'
    case 'state history'
      set choices '--help --history-dir --project-id -h'
    case '*'
      return 1
  end
  if set -q argv[1]
    test -n "$prev"; or test "$route" = 'pack inspect --type'
    return $status
  end
  switch "$route"
    case 'baseline approve'
      set repeatable --fingerprint
      string match -q '*|dry-run=false|*' -- "$seen"; and set -a blocked --format=yaml -f=yaml
    case 'baseline create'
      string match -q '*|dry-run=false|*' -- "$seen"; and set -a blocked --format=yaml -f=yaml
    case 'baseline renew'
      set repeatable --fingerprint
      string match -q '*|dry-run=false|*' -- "$seen"; and set -a blocked --format=yaml -f=yaml
    case 'compare'
      set repeatable --report -r
      string match -q '*|@allow-baseline-globs|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@allow-osv-network|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@allow-source-upload|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@approved-sha256|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@baseline|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@harness|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-allow-loopback|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-api-key-env|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock --repo -R
      string match -q '*|@llm-aws-access-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-aws-region|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-aws-secret-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-aws-session-token-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-endpoint|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-input-bytes|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-output-tokens|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-requests|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-response-bytes|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-model|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-provider|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-timeout|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-allow-loopback|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-cache|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-cache-max-age|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-endpoint|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-max-requests|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-snapshot-dir|*' -- "$seen"; and set -a blocked --allow-osv-network --repo -R
      string match -q '*|@output|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|@quality-review|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@repo|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@report|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|@review|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@rulepack|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y
      string match -q '*|@rulepack-sha256|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y
      string match -q '*|@yara|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --rulepack --rulepack-sha256 -R
      string match -q '*|allow-osv-network=true|*' -- "$seen"; and set -a blocked --osv-snapshot-dir
      string match -q '*|allow-source-upload=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=review --profile=standard -p=review -p=standard
      string match -q '*|checks=without-yara|*' -- "$seen"; and set -a blocked --rulepack --rulepack-sha256 --yara -y
      string match -q '*|format=markdown|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=pretty|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=sarif|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|llm-provider=anthropic|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=anthropic-proxy|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=bedrock|*' -- "$seen"; and set -a blocked --llm-api-key-env
      string match -q '*|llm-provider=chat-completions|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|profile=review|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara --repo -R
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|review=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|show-config=true|*' -- "$seen"; and set -a blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r
    case 'compare --repo'
      set repeatable --report -r
      string match -q '*|@output|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|@pack|*' -- "$seen"; and set -a blocked --pack-store --policy
      string match -q '*|@pack-key|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-publisher|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-sha256|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-store|*' -- "$seen"; and set -a blocked --pack --policy
      string match -q '*|@pack-version|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@policy|*' -- "$seen"; and set -a blocked --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version
      string match -q '*|@report|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=standard -p=standard
      string match -q '*|format=markdown|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=pretty|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=sarif|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|show-config=true|*' -- "$seen"; and set -a blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r
    case 'config show'
      set repeatable --external-origin
      string match -q '*|@allow-baseline-globs|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@allow-download|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@allow-osv-network|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@allow-source-upload|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@baseline|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@checks|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@config|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@coverage|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@defaults|*' -- "$seen"; and set -a blocked --allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --git --git-auth-origin --git-auth-user --git-token-env --harness --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target-workers --timeout --workers --yara -G -b -c -p -t -w -y
      string match -q '*|@download-allow-loopback|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@download-timeout|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@external-depth|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@external-max-bytes|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@external-max-requests|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@external-origin|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@extract-depth|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@extract-entries|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@extract-object-size|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@extract-objects|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@extract-size|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@fail-on|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@follow-external|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@git|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@git-auth-origin|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@git-auth-user|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@git-token-env|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@harness|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-allow-loopback|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-api-key-env|*' -- "$seen"; and set -a blocked --defaults --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock
      string match -q '*|@llm-aws-access-key-env|*' -- "$seen"; and set -a blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-region|*' -- "$seen"; and set -a blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-secret-key-env|*' -- "$seen"; and set -a blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-session-token-env|*' -- "$seen"; and set -a blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-endpoint|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-max-input-bytes|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-max-output-tokens|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-max-requests|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-max-response-bytes|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-model|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-provider|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@llm-timeout|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-archive-size|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-entries|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-file-size|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-files|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-findings|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-matches-per-rule|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-operations|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@max-size|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@osv|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@osv-allow-loopback|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@osv-cache|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@osv-cache-max-age|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@osv-endpoint|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@osv-max-requests|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@osv-snapshot-dir|*' -- "$seen"; and set -a blocked --allow-osv-network --defaults
      string match -q '*|@parser-timeout|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@per-target-entries|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@per-target-files|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@per-target-size|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@profile|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@quality-review|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@review|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@rulepack|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --defaults --yara -y
      string match -q '*|@rulepack-sha256|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --defaults --yara -y
      string match -q '*|@target-workers|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@timeout|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@workers|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|@yara|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --defaults --rulepack --rulepack-sha256
      string match -q '*|allow-download=false|*' -- "$seen"; and set -a blocked --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env -G
      string match -q '*|allow-osv-network=true|*' -- "$seen"; and set -a blocked --osv-snapshot-dir
      string match -q '*|allow-source-upload=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=review --profile=standard -p=review -p=standard
      string match -q '*|checks=without-yara|*' -- "$seen"; and set -a blocked --rulepack --rulepack-sha256 --yara -y
      string match -q '*|defaults=false|*' -- "$seen"; and set -a blocked --defaults
      string match -q '*|follow-external=false|*' -- "$seen"; and set -a blocked --external-depth --external-max-bytes --external-max-requests --external-origin
      string match -q '*|llm-provider=anthropic|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=anthropic-proxy|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=bedrock|*' -- "$seen"; and set -a blocked --llm-api-key-env
      string match -q '*|llm-provider=chat-completions|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|profile=review|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|review=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
    case 'config validate'
      set repeatable --external-origin
      string match -q '*|@llm-api-key-env|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock
      string match -q '*|@llm-aws-access-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-region|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-secret-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-session-token-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@osv-snapshot-dir|*' -- "$seen"; and set -a blocked --allow-osv-network
      string match -q '*|@rulepack|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@rulepack-sha256|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@yara|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256
      string match -q '*|allow-download=false|*' -- "$seen"; and set -a blocked --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env -G
      string match -q '*|allow-osv-network=true|*' -- "$seen"; and set -a blocked --osv-snapshot-dir
      string match -q '*|allow-source-upload=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=review --profile=standard -p=review -p=standard
      string match -q '*|checks=without-yara|*' -- "$seen"; and set -a blocked --rulepack --rulepack-sha256 --yara -y
      string match -q '*|follow-external=false|*' -- "$seen"; and set -a blocked --external-depth --external-max-bytes --external-max-requests --external-origin
      string match -q '*|llm-provider=anthropic|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=anthropic-proxy|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=bedrock|*' -- "$seen"; and set -a blocked --llm-api-key-env
      string match -q '*|llm-provider=chat-completions|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|profile=review|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|review=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
    case 'discover'
      set repeatable --exclude-path --include-path --kind --project -k
      string match -q '*|@format|*' -- "$seen"; and set -a blocked --scan --snapshot -s
      string match -q '*|@output|*' -- "$seen"; and set -a blocked --scan --snapshot -s
      string match -q '*|@project|*' -- "$seen"; and set -a blocked --no-project
      string match -q '*|@snapshot|*' -- "$seen"; and set -a blocked --agent=all --format --output --scan -a=all -f -o @project
      string match -q '*|agent=all|*' -- "$seen"; and set -a blocked --snapshot -s
      string match -q '*|no-project=true|*' -- "$seen"; and set -a blocked --project
      string match -q '*|project=multiple|*' -- "$seen"; and set -a blocked --snapshot -s
      string match -q '*|scan=true|*' -- "$seen"; and set -a blocked --format --output --snapshot -f -o -s
    case 'knowledge'
      string match -q '*|@mode|*' -- "$seen"; and set -a blocked --format=yaml -f=yaml
      string match -q '*|format=yaml|*' -- "$seen"; and set -a blocked --mode
    case 'mcp'
      set repeatable --external-origin --origin --target
      string match -q '*|@listen|*' -- "$seen"; and set -a blocked --transport=stdio
      string match -q '*|@llm-api-key-env|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock
      string match -q '*|@llm-aws-access-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-region|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-secret-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-session-token-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@origin|*' -- "$seen"; and set -a blocked --transport=stdio
      string match -q '*|@osv-snapshot-dir|*' -- "$seen"; and set -a blocked --allow-osv-network
      string match -q '*|@rulepack|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@rulepack-sha256|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@token-env|*' -- "$seen"; and set -a blocked --transport=stdio
      string match -q '*|@yara|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256
      string match -q '*|allow-download=false|*' -- "$seen"; and set -a blocked --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env -G
      string match -q '*|allow-osv-network=true|*' -- "$seen"; and set -a blocked --osv-snapshot-dir
      string match -q '*|allow-source-upload=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=review --profile=standard -p=review -p=standard
      string match -q '*|checks=without-yara|*' -- "$seen"; and set -a blocked --rulepack --rulepack-sha256 --yara -y
      string match -q '*|follow-external=false|*' -- "$seen"; and set -a blocked --external-depth --external-max-bytes --external-max-requests --external-origin
      string match -q '*|llm-provider=anthropic|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=anthropic-proxy|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=bedrock|*' -- "$seen"; and set -a blocked --llm-api-key-env
      string match -q '*|llm-provider=chat-completions|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|profile=review|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|review=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|transport=http|*' -- "$seen"; and set -a blocked --transport=stdio
      string match -q '*|transport=stdio|*' -- "$seen"; and set -a blocked --listen --origin --token-env --transport=http
    case 'pack import'
      string match -q '*|@pack|*' -- "$seen"; and set -a blocked --pack-store
      string match -q '*|@pack-store|*' -- "$seen"; and set -a blocked --pack
    case 'pack trial'
      string match -q '*|@pack|*' -- "$seen"; and set -a blocked --pack-store
      string match -q '*|@pack-store|*' -- "$seen"; and set -a blocked --pack
    case 'scan'
      set repeatable --exclude --external-origin --report -r
      string match -q '*|@allow-baseline-globs|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@allow-download|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@allow-osv-network|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@allow-source-upload|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@baseline|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@download-allow-loopback|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@download-sha256|*' -- "$seen"; and set -a blocked --git --repo -G -R
      string match -q '*|@download-timeout|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@environment|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@exclude|*' -- "$seen"; and set -a blocked --environment --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --repo --stdin -E -R -i
      string match -q '*|@external-depth|*' -- "$seen"; and set -a blocked --exclude --repo -R
      string match -q '*|@external-max-bytes|*' -- "$seen"; and set -a blocked --exclude --repo -R
      string match -q '*|@external-max-requests|*' -- "$seen"; and set -a blocked --exclude --repo -R
      string match -q '*|@external-origin|*' -- "$seen"; and set -a blocked --exclude --repo -R
      string match -q '*|@follow-external|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@git|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@git-auth-origin|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@git-auth-user|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@git-token-env|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@harness|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-allow-loopback|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-api-key-env|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock --repo -R
      string match -q '*|@llm-aws-access-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-aws-region|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-aws-secret-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-aws-session-token-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R
      string match -q '*|@llm-endpoint|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-input-bytes|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-output-tokens|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-requests|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-max-response-bytes|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-model|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-provider|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@llm-timeout|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-allow-loopback|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-cache|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-cache-max-age|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-endpoint|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-max-requests|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@osv-snapshot-dir|*' -- "$seen"; and set -a blocked --allow-osv-network --repo -R
      string match -q '*|@output|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|@quality-review|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@repo|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@report|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|@review|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@revision|*' -- "$seen"; and set -a blocked --repo -R
      string match -q '*|@rulepack|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y
      string match -q '*|@rulepack-sha256|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y
      string match -q '*|@stdin|*' -- "$seen"; and set -a blocked --environment --exclude --repo -E -R
      string match -q '*|@yara|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --rulepack --rulepack-sha256 -R
      string match -q '*|allow-download=false|*' -- "$seen"; and set -a blocked --download-allow-loopback --download-sha256 --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env --revision -G
      string match -q '*|allow-osv-network=true|*' -- "$seen"; and set -a blocked --osv-snapshot-dir
      string match -q '*|allow-source-upload=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=review --profile=standard -p=review -p=standard
      string match -q '*|checks=without-yara|*' -- "$seen"; and set -a blocked --rulepack --rulepack-sha256 --yara -y
      string match -q '*|environment=true|*' -- "$seen"; and set -a blocked --exclude --stdin -i
      string match -q '*|follow-external=false|*' -- "$seen"; and set -a blocked --external-depth --external-max-bytes --external-max-requests --external-origin
      string match -q '*|follow-external=true|*' -- "$seen"; and set -a blocked --exclude
      string match -q '*|format=markdown|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=pretty|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=sarif|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|git=true|*' -- "$seen"; and set -a blocked --download-sha256
      string match -q '*|llm-provider=anthropic|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=anthropic-proxy|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=bedrock|*' -- "$seen"; and set -a blocked --llm-api-key-env
      string match -q '*|llm-provider=chat-completions|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|profile=review|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara --repo -R
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|review=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|show-config=true|*' -- "$seen"; and set -a blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r
    case 'scan --repo'
      set repeatable --report -r
      string match -q '*|@output|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|@pack|*' -- "$seen"; and set -a blocked --pack-store --policy
      string match -q '*|@pack-key|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-publisher|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-sha256|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-store|*' -- "$seen"; and set -a blocked --pack --policy
      string match -q '*|@pack-version|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@policy|*' -- "$seen"; and set -a blocked --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version
      string match -q '*|@report|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|@save-candidate|*' -- "$seen"; and set -a blocked --state --state-envelope --state-key
      string match -q '*|@state|*' -- "$seen"; and set -a blocked --save-candidate
      string match -q '*|@state-envelope|*' -- "$seen"; and set -a blocked --save-candidate
      string match -q '*|@state-key|*' -- "$seen"; and set -a blocked --save-candidate
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=standard -p=standard
      string match -q '*|format=markdown|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=pretty|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|format=sarif|*' -- "$seen"; and set -a blocked --show-config
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|show-config=true|*' -- "$seen"; and set -a blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r
    case 'snapshot compare'
      set repeatable --report --root -r
      string match -q '*|@candidate|*' -- "$seen"; and set -a blocked --empty --root --save-candidate
      string match -q '*|@llm-api-key-env|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock
      string match -q '*|@llm-aws-access-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-region|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-secret-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-session-token-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@osv-snapshot-dir|*' -- "$seen"; and set -a blocked --allow-osv-network
      string match -q '*|@root|*' -- "$seen"; and set -a blocked --candidate --empty
      string match -q '*|@rulepack|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@rulepack-sha256|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@save-candidate|*' -- "$seen"; and set -a blocked --candidate --empty
      string match -q '*|@yara|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256
      string match -q '*|allow-osv-network=true|*' -- "$seen"; and set -a blocked --osv-snapshot-dir
      string match -q '*|allow-source-upload=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=review --profile=standard -p=review -p=standard
      string match -q '*|checks=without-yara|*' -- "$seen"; and set -a blocked --rulepack --rulepack-sha256 --yara -y
      string match -q '*|empty=true|*' -- "$seen"; and set -a blocked --candidate --root --save-candidate
      string match -q '*|llm-provider=anthropic|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=anthropic-proxy|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=bedrock|*' -- "$seen"; and set -a blocked --llm-api-key-env
      string match -q '*|llm-provider=chat-completions|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|profile=review|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|review=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
    case 'snapshot create'
      set repeatable --report --root -r
      string match -q '*|@llm-api-key-env|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock
      string match -q '*|@llm-aws-access-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-region|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-secret-key-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@llm-aws-session-token-env|*' -- "$seen"; and set -a blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions
      string match -q '*|@osv-snapshot-dir|*' -- "$seen"; and set -a blocked --allow-osv-network
      string match -q '*|@rulepack|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@rulepack-sha256|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y
      string match -q '*|@yara|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256
      string match -q '*|allow-osv-network=true|*' -- "$seen"; and set -a blocked --osv-snapshot-dir
      string match -q '*|allow-source-upload=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=review --profile=standard -p=review -p=standard
      string match -q '*|checks=without-yara|*' -- "$seen"; and set -a blocked --rulepack --rulepack-sha256 --yara -y
      string match -q '*|llm-provider=anthropic|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=anthropic-proxy|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|llm-provider=bedrock|*' -- "$seen"; and set -a blocked --llm-api-key-env
      string match -q '*|llm-provider=chat-completions|*' -- "$seen"; and set -a blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env
      string match -q '*|profile=review|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
      string match -q '*|review=false|*' -- "$seen"; and set -a blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review
    case 'state approve'
      string match -q '*|@pack|*' -- "$seen"; and set -a blocked --pack-store --policy
      string match -q '*|@pack-key|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-publisher|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-sha256|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@pack-store|*' -- "$seen"; and set -a blocked --pack --policy
      string match -q '*|@pack-version|*' -- "$seen"; and set -a blocked --policy
      string match -q '*|@policy|*' -- "$seen"; and set -a blocked --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version
      string match -q '*|checks=subset|*' -- "$seen"; and set -a blocked --profile=standard -p=standard
      string match -q '*|profile=standard|*' -- "$seen"; and set -a blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara
  end
  for word in (string split ' ' -- $choices)
    set -l key $word
    if test -n "$prev"
      set key "$prev=$word"
    end
    if test -z "$prev"; and not contains -- "$word" $repeatable; and string match -q "*|$word|*" -- "$seen"
      continue
    end
    if string match -q -- '--*' "$key"
      set -l marker (string replace -- '--' '@' "$key")
      if contains -- "$marker" $blocked; and string match -q "*|$marker|*" -- "$seen"
        continue
      end
    end
    contains -- "$key" $blocked; or printf '%s\n' "$word"
  end
end
complete -c scout -a '(__scout_words)'
complete -c scout -f -n '__scout_words enum'
