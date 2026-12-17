_scout() {
  local route='' arg choices='' prev='' token repeatable='' seen='|' blocked=' '
  COMPREPLY=()
  local i
  for ((i=1; i<COMP_CWORD; i++)); do
    arg=${COMP_WORDS[i]}
    if [[ -z $prev && $arg == -* && $((i+2)) -lt $COMP_CWORD && ${COMP_WORDS[i+1]} == '=' ]]; then
      arg="$arg=${COMP_WORDS[i+2]}"
      i=$((i+2))
    fi
    token="${prev:+$prev=}$arg"
    if [[ $token == -[a-zA-Z][a-zA-Z]* && $token != *=* ]]; then
      if [[ $token == *A* ]]; then seen="${seen}@files|--files|-A|files=activation|"; fi
      if [[ $token == *E* ]]; then seen="${seen}@environment|--environment|-E|environment=true|"; fi
      if [[ $token == *G* ]]; then seen="${seen}@git|--git|-G|git=true|"; fi
      if [[ $token == *R* ]]; then seen="${seen}@repo|--repo|-R|repo=true|"; fi
      if [[ $token == *d* ]]; then seen="${seen}@dry-run|--dry-run|-d|dry-run=true|"; fi
      if [[ $token == *h* ]]; then seen="${seen}@help|--help|-h|help=true|"; fi
    fi
    case $token in --checks=*python*) ;; --checks=*) seen="${seen}checks=subset|";; esac
    case $token in --checks=*yaml*) ;; --checks=*) seen="${seen}checks=subset|";; esac
    case $token in --checks=*toml*) ;; --checks=*) seen="${seen}checks=subset|";; esac
    case $token in --checks=*yara*) ;; --checks=*) seen="${seen}checks=subset|";; esac
    case $token in --checks=*patterns*) ;; --checks=*) seen="${seen}checks=subset|";; esac
    case $token in --checks=*yara*) ;; --checks=*) seen="${seen}checks=without-yara|";; esac
    if [[ $token == --project=* && $seen == *'|@project|'* ]]; then seen="${seen}project=multiple|"; fi
    case $token in
      --agent=*|-a=*) seen="${seen}@agent|--agent|-a|";;
      --all|--all=*) seen="${seen}@all|--all|";;
      --allow-baseline-globs|--allow-baseline-globs=*) seen="${seen}@allow-baseline-globs|--allow-baseline-globs|";;
      --allow-download|--allow-download=*) seen="${seen}@allow-download|--allow-download|";;
      --allow-loopback|--allow-loopback=*) seen="${seen}@allow-loopback|--allow-loopback|";;
      --allow-network|--allow-network=*) seen="${seen}@allow-network|--allow-network|";;
      --allow-osv-network|--allow-osv-network=*) seen="${seen}@allow-osv-network|--allow-osv-network|";;
      --allow-source-upload|--allow-source-upload=*) seen="${seen}@allow-source-upload|--allow-source-upload|";;
      --approved-sha256=*) seen="${seen}@approved-sha256|--approved-sha256|";;
      --artifact=*) seen="${seen}@artifact|--artifact|";;
      --at=*) seen="${seen}@at|--at|";;
      --baseline=*|-b=*) seen="${seen}@baseline|--baseline|-b|";;
      --bundle=*) seen="${seen}@bundle|--bundle|";;
      --candidate=*) seen="${seen}@candidate|--candidate|";;
      --changes=*) seen="${seen}@changes|--changes|";;
      --checks=*) seen="${seen}@checks|--checks|";;
      --claude-home=*) seen="${seen}@claude-home|--claude-home|";;
      --codex-home=*) seen="${seen}@codex-home|--codex-home|";;
      --concurrency=*) seen="${seen}@concurrency|--concurrency|";;
      --config=*|-c=*) seen="${seen}@config|--config|-c|";;
      --copilot-home=*) seen="${seen}@copilot-home|--copilot-home|";;
      --coverage=*) seen="${seen}@coverage|--coverage|";;
      --current=*) seen="${seen}@current|--current|";;
      --cursor-home=*) seen="${seen}@cursor-home|--cursor-home|";;
      --deepseek-home=*) seen="${seen}@deepseek-home|--deepseek-home|";;
      --defaults|--defaults=*) seen="${seen}@defaults|--defaults|";;
      --download-allow-loopback|--download-allow-loopback=*) seen="${seen}@download-allow-loopback|--download-allow-loopback|";;
      --download-sha256=*) seen="${seen}@download-sha256|--download-sha256|";;
      --download-timeout=*) seen="${seen}@download-timeout|--download-timeout|";;
      --dry-run|--dry-run=*|-d|-d=*) seen="${seen}@dry-run|--dry-run|-d|";;
      --empty|--empty=*) seen="${seen}@empty|--empty|";;
      --endpoint=*) seen="${seen}@endpoint|--endpoint|";;
      --envelope=*) seen="${seen}@envelope|--envelope|";;
      --environment|--environment=*|-E|-E=*) seen="${seen}@environment|--environment|-E|";;
      --exclude=*) seen="${seen}@exclude|--exclude|";;
      --exclude-path=*) seen="${seen}@exclude-path|--exclude-path|";;
      --expected-digest=*) seen="${seen}@expected-digest|--expected-digest|";;
      --expires=*) seen="${seen}@expires|--expires|";;
      --external-depth=*) seen="${seen}@external-depth|--external-depth|";;
      --external-max-bytes=*) seen="${seen}@external-max-bytes|--external-max-bytes|";;
      --external-max-requests=*) seen="${seen}@external-max-requests|--external-max-requests|";;
      --external-origin=*) seen="${seen}@external-origin|--external-origin|";;
      --extract-depth=*) seen="${seen}@extract-depth|--extract-depth|";;
      --extract-entries=*) seen="${seen}@extract-entries|--extract-entries|";;
      --extract-object-size=*) seen="${seen}@extract-object-size|--extract-object-size|";;
      --extract-objects=*) seen="${seen}@extract-objects|--extract-objects|";;
      --extract-size=*) seen="${seen}@extract-size|--extract-size|";;
      --fail-on=*) seen="${seen}@fail-on|--fail-on|";;
      --files=*|-A) seen="${seen}@files|--files|-A|";;
      --fingerprint=*) seen="${seen}@fingerprint|--fingerprint|";;
      --follow-external|--follow-external=*) seen="${seen}@follow-external|--follow-external|";;
      --format=*|-f=*) seen="${seen}@format|--format|-f|";;
      --from=*) seen="${seen}@from|--from|";;
      --gemini-home=*) seen="${seen}@gemini-home|--gemini-home|";;
      --git|--git=*|-G|-G=*) seen="${seen}@git|--git|-G|";;
      --git-auth-origin=*) seen="${seen}@git-auth-origin|--git-auth-origin|";;
      --git-auth-user=*) seen="${seen}@git-auth-user|--git-auth-user|";;
      --git-token-env=*) seen="${seen}@git-token-env|--git-token-env|";;
      --grok-home=*) seen="${seen}@grok-home|--grok-home|";;
      --harness=*) seen="${seen}@harness|--harness|";;
      --help|--help=*|-h|-h=*) seen="${seen}@help|--help|-h|";;
      --help-all|--help-all=*) seen="${seen}@help-all|--help-all|";;
      --history-dir=*) seen="${seen}@history-dir|--history-dir|";;
      --home=*) seen="${seen}@home|--home|";;
      --id=*) seen="${seen}@id|--id|";;
      --include-path=*) seen="${seen}@include-path|--include-path|";;
      --kimi-home=*) seen="${seen}@kimi-home|--kimi-home|";;
      --kind=*|-k=*) seen="${seen}@kind|--kind|-k|";;
      --latest|--latest=*) seen="${seen}@latest|--latest|";;
      --listen=*) seen="${seen}@listen|--listen|";;
      --llm-allow-loopback|--llm-allow-loopback=*) seen="${seen}@llm-allow-loopback|--llm-allow-loopback|";;
      --llm-api-key-env=*) seen="${seen}@llm-api-key-env|--llm-api-key-env|";;
      --llm-aws-access-key-env=*) seen="${seen}@llm-aws-access-key-env|--llm-aws-access-key-env|";;
      --llm-aws-region=*) seen="${seen}@llm-aws-region|--llm-aws-region|";;
      --llm-aws-secret-key-env=*) seen="${seen}@llm-aws-secret-key-env|--llm-aws-secret-key-env|";;
      --llm-aws-session-token-env=*) seen="${seen}@llm-aws-session-token-env|--llm-aws-session-token-env|";;
      --llm-endpoint=*) seen="${seen}@llm-endpoint|--llm-endpoint|";;
      --llm-max-input-bytes=*) seen="${seen}@llm-max-input-bytes|--llm-max-input-bytes|";;
      --llm-max-output-tokens=*) seen="${seen}@llm-max-output-tokens|--llm-max-output-tokens|";;
      --llm-max-requests=*) seen="${seen}@llm-max-requests|--llm-max-requests|";;
      --llm-max-response-bytes=*) seen="${seen}@llm-max-response-bytes|--llm-max-response-bytes|";;
      --llm-model=*) seen="${seen}@llm-model|--llm-model|";;
      --llm-provider=*) seen="${seen}@llm-provider|--llm-provider|";;
      --llm-timeout=*) seen="${seen}@llm-timeout|--llm-timeout|";;
      --max-archive-size=*) seen="${seen}@max-archive-size|--max-archive-size|";;
      --max-bytes=*) seen="${seen}@max-bytes|--max-bytes|";;
      --max-changes=*) seen="${seen}@max-changes|--max-changes|";;
      --max-depth=*) seen="${seen}@max-depth|--max-depth|";;
      --max-entries=*) seen="${seen}@max-entries|--max-entries|";;
      --max-file-size=*) seen="${seen}@max-file-size|--max-file-size|";;
      --max-files=*) seen="${seen}@max-files|--max-files|";;
      --max-findings=*) seen="${seen}@max-findings|--max-findings|";;
      --max-matches-per-rule=*) seen="${seen}@max-matches-per-rule|--max-matches-per-rule|";;
      --max-operations=*) seen="${seen}@max-operations|--max-operations|";;
      --max-pages=*) seen="${seen}@max-pages|--max-pages|";;
      --max-size=*) seen="${seen}@max-size|--max-size|";;
      --mode=*) seen="${seen}@mode|--mode|";;
      --name=*) seen="${seen}@name|--name|";;
      --no-project|--no-project=*) seen="${seen}@no-project|--no-project|";;
      --openclaw-home=*) seen="${seen}@openclaw-home|--openclaw-home|";;
      --opencode-home=*) seen="${seen}@opencode-home|--opencode-home|";;
      --origin=*) seen="${seen}@origin|--origin|";;
      --osv|--osv=*) seen="${seen}@osv|--osv|";;
      --osv-allow-loopback|--osv-allow-loopback=*) seen="${seen}@osv-allow-loopback|--osv-allow-loopback|";;
      --osv-cache=*) seen="${seen}@osv-cache|--osv-cache|";;
      --osv-cache-max-age=*) seen="${seen}@osv-cache-max-age|--osv-cache-max-age|";;
      --osv-endpoint=*) seen="${seen}@osv-endpoint|--osv-endpoint|";;
      --osv-max-requests=*) seen="${seen}@osv-max-requests|--osv-max-requests|";;
      --osv-snapshot-dir=*) seen="${seen}@osv-snapshot-dir|--osv-snapshot-dir|";;
      --output=*|-o=*) seen="${seen}@output|--output|-o|";;
      --pack=*) seen="${seen}@pack|--pack|";;
      --pack-key=*) seen="${seen}@pack-key|--pack-key|";;
      --pack-publisher=*) seen="${seen}@pack-publisher|--pack-publisher|";;
      --pack-sha256=*) seen="${seen}@pack-sha256|--pack-sha256|";;
      --pack-store=*) seen="${seen}@pack-store|--pack-store|";;
      --pack-version=*) seen="${seen}@pack-version|--pack-version|";;
      --parser-timeout=*) seen="${seen}@parser-timeout|--parser-timeout|";;
      --per-target-entries=*) seen="${seen}@per-target-entries|--per-target-entries|";;
      --per-target-files=*) seen="${seen}@per-target-files|--per-target-files|";;
      --per-target-size=*) seen="${seen}@per-target-size|--per-target-size|";;
      --policy=*) seen="${seen}@policy|--policy|";;
      --pr-head=*) seen="${seen}@pr-head|--pr-head|";;
      --pr-path=*) seen="${seen}@pr-path|--pr-path|";;
      --pr-provider=*) seen="${seen}@pr-provider|--pr-provider|";;
      --pretty|--pretty=*) seen="${seen}@pretty|--pretty|";;
      --previous-digest=*) seen="${seen}@previous-digest|--previous-digest|";;
      --previous-sha256=*) seen="${seen}@previous-sha256|--previous-sha256|";;
      --profile=*|-p=*) seen="${seen}@profile|--profile|-p|";;
      --project=*) seen="${seen}@project|--project|";;
      --project-id=*) seen="${seen}@project-id|--project-id|";;
      --public-key=*) seen="${seen}@public-key|--public-key|";;
      --quality-review|--quality-review=*) seen="${seen}@quality-review|--quality-review|";;
      --qwen-home=*) seen="${seen}@qwen-home|--qwen-home|";;
      --reason=*) seen="${seen}@reason|--reason|";;
      --repo|--repo=*|-R|-R=*) seen="${seen}@repo|--repo|-R|";;
      --report=*|-r=*) seen="${seen}@report|--report|-r|";;
      --review|--review=*) seen="${seen}@review|--review|";;
      --revision=*) seen="${seen}@revision|--revision|";;
      --root=*) seen="${seen}@root|--root|";;
      --rotate-from-key-sha256=*) seen="${seen}@rotate-from-key-sha256|--rotate-from-key-sha256|";;
      --rulepack=*) seen="${seen}@rulepack|--rulepack|";;
      --rulepack-sha256=*) seen="${seen}@rulepack-sha256|--rulepack-sha256|";;
      --save-candidate=*) seen="${seen}@save-candidate|--save-candidate|";;
      --scan|--scan=*) seen="${seen}@scan|--scan|";;
      --sha256=*) seen="${seen}@sha256|--sha256|";;
      --show-config|--show-config=*) seen="${seen}@show-config|--show-config|";;
      --snapshot=*|-s=*) seen="${seen}@snapshot|--snapshot|-s|";;
      --source=*) seen="${seen}@source|--source|";;
      --source-diff|--source-diff=*) seen="${seen}@source-diff|--source-diff|";;
      --source-id=*) seen="${seen}@source-id|--source-id|";;
      --state=*) seen="${seen}@state|--state|";;
      --state-envelope=*) seen="${seen}@state-envelope|--state-envelope|";;
      --state-key=*) seen="${seen}@state-key|--state-key|";;
      --stdin=*|-i=*) seen="${seen}@stdin|--stdin|-i|";;
      --subject=*) seen="${seen}@subject|--subject|";;
      --system|--system=*) seen="${seen}@system|--system|";;
      --target=*) seen="${seen}@target|--target|";;
      --target-workers=*) seen="${seen}@target-workers|--target-workers|";;
      --timeout=*|-t=*) seen="${seen}@timeout|--timeout|-t|";;
      --token-env=*) seen="${seen}@token-env|--token-env|";;
      --tool-timeout=*) seen="${seen}@tool-timeout|--tool-timeout|";;
      --transport=*) seen="${seen}@transport|--transport|";;
      --trial=*) seen="${seen}@trial|--trial|";;
      --version=*|-v=*) seen="${seen}@version|--version|-v|";;
      --workers=*|-w=*) seen="${seen}@workers|--workers|-w|";;
      --yara=*|-y=*) seen="${seen}@yara|--yara|-y|";;
      --zcode-home=*) seen="${seen}@zcode-home|--zcode-home|";;
    esac
    case $token in
      --agent=all|-a=all) seen="${seen}agent=all|";;
      --agent=claude-code|-a=claude-code) seen="${seen}agent=claude-code|";;
      --agent=codex|-a=codex) seen="${seen}agent=codex|";;
      --agent=copilot-cli|-a=copilot-cli) seen="${seen}agent=copilot-cli|";;
      --agent=cursor|-a=cursor) seen="${seen}agent=cursor|";;
      --agent=deepseek-harness|-a=deepseek-harness) seen="${seen}agent=deepseek-harness|";;
      --agent=gemini-cli|-a=gemini-cli) seen="${seen}agent=gemini-cli|";;
      --agent=grok-cli|-a=grok-cli) seen="${seen}agent=grok-cli|";;
      --agent=kimi-code|-a=kimi-code) seen="${seen}agent=kimi-code|";;
      --agent=openclaw|-a=openclaw) seen="${seen}agent=openclaw|";;
      --agent=opencode|-a=opencode) seen="${seen}agent=opencode|";;
      --agent=qwen-code|-a=qwen-code) seen="${seen}agent=qwen-code|";;
      --agent=zcode|-a=zcode) seen="${seen}agent=zcode|";;
      --allow-download=0|--allow-download=F|--allow-download=FALSE|--allow-download=False|--allow-download=f|--allow-download=false) seen="${seen}allow-download=false|";;
      --allow-download|--allow-download=1|--allow-download=T|--allow-download=TRUE|--allow-download=True|--allow-download=t|--allow-download=true) seen="${seen}allow-download=true|";;
      --allow-network=0|--allow-network=F|--allow-network=FALSE|--allow-network=False|--allow-network=f|--allow-network=false) seen="${seen}allow-network=false|";;
      --allow-network|--allow-network=1|--allow-network=T|--allow-network=TRUE|--allow-network=True|--allow-network=t|--allow-network=true) seen="${seen}allow-network=true|";;
      --allow-osv-network=0|--allow-osv-network=F|--allow-osv-network=FALSE|--allow-osv-network=False|--allow-osv-network=f|--allow-osv-network=false) seen="${seen}allow-osv-network=false|";;
      --allow-osv-network|--allow-osv-network=1|--allow-osv-network=T|--allow-osv-network=TRUE|--allow-osv-network=True|--allow-osv-network=t|--allow-osv-network=true) seen="${seen}allow-osv-network=true|";;
      --allow-source-upload=0|--allow-source-upload=F|--allow-source-upload=FALSE|--allow-source-upload=False|--allow-source-upload=f|--allow-source-upload=false) seen="${seen}allow-source-upload=false|";;
      --allow-source-upload|--allow-source-upload=1|--allow-source-upload=T|--allow-source-upload=TRUE|--allow-source-upload=True|--allow-source-upload=t|--allow-source-upload=true) seen="${seen}allow-source-upload=true|";;
      --defaults=0|--defaults=F|--defaults=FALSE|--defaults=False|--defaults=f|--defaults=false) seen="${seen}defaults=false|";;
      --defaults|--defaults=1|--defaults=T|--defaults=TRUE|--defaults=True|--defaults=t|--defaults=true) seen="${seen}defaults=true|";;
      --download-allow-loopback=0|--download-allow-loopback=F|--download-allow-loopback=FALSE|--download-allow-loopback=False|--download-allow-loopback=f|--download-allow-loopback=false) seen="${seen}download-allow-loopback=false|";;
      --download-allow-loopback|--download-allow-loopback=1|--download-allow-loopback=T|--download-allow-loopback=TRUE|--download-allow-loopback=True|--download-allow-loopback=t|--download-allow-loopback=true) seen="${seen}download-allow-loopback=true|";;
      --dry-run=0|--dry-run=F|--dry-run=FALSE|--dry-run=False|--dry-run=f|--dry-run=false|-d=0|-d=F|-d=FALSE|-d=False|-d=f|-d=false) seen="${seen}dry-run=false|";;
      --dry-run|--dry-run=1|--dry-run=T|--dry-run=TRUE|--dry-run=True|--dry-run=t|--dry-run=true|-d|-d=1|-d=T|-d=TRUE|-d=True|-d=t|-d=true) seen="${seen}dry-run=true|";;
      --empty=0|--empty=F|--empty=FALSE|--empty=False|--empty=f|--empty=false) seen="${seen}empty=false|";;
      --empty|--empty=1|--empty=T|--empty=TRUE|--empty=True|--empty=t|--empty=true) seen="${seen}empty=true|";;
      --environment=0|--environment=F|--environment=FALSE|--environment=False|--environment=f|--environment=false|-E=0|-E=F|-E=FALSE|-E=False|-E=f|-E=false) seen="${seen}environment=false|";;
      --environment|--environment=1|--environment=T|--environment=TRUE|--environment=True|--environment=t|--environment=true|-E|-E=1|-E=T|-E=TRUE|-E=True|-E=t|-E=true) seen="${seen}environment=true|";;
      --follow-external=0|--follow-external=F|--follow-external=FALSE|--follow-external=False|--follow-external=f|--follow-external=false) seen="${seen}follow-external=false|";;
      --follow-external|--follow-external=1|--follow-external=T|--follow-external=TRUE|--follow-external=True|--follow-external=t|--follow-external=true) seen="${seen}follow-external=true|";;
      --format=auto|-f=auto) seen="${seen}format=auto|";;
      --format=json|-f=json) seen="${seen}format=json|";;
      --format=markdown|-f=markdown) seen="${seen}format=markdown|";;
      --format=pretty|-f=pretty) seen="${seen}format=pretty|";;
      --format=sarif|-f=sarif) seen="${seen}format=sarif|";;
      --format=text|-f=text) seen="${seen}format=text|";;
      --format=yaml|-f=yaml) seen="${seen}format=yaml|";;
      --git=0|--git=F|--git=FALSE|--git=False|--git=f|--git=false|-G=0|-G=F|-G=FALSE|-G=False|-G=f|-G=false) seen="${seen}git=false|";;
      --git|--git=1|--git=T|--git=TRUE|--git=True|--git=t|--git=true|-G|-G=1|-G=T|-G=TRUE|-G=True|-G=t|-G=true) seen="${seen}git=true|";;
      --llm-provider=anthropic) seen="${seen}llm-provider=anthropic|";;
      --llm-provider=anthropic-proxy) seen="${seen}llm-provider=anthropic-proxy|";;
      --llm-provider=bedrock) seen="${seen}llm-provider=bedrock|";;
      --llm-provider=chat-completions) seen="${seen}llm-provider=chat-completions|";;
      --no-project=0|--no-project=F|--no-project=FALSE|--no-project=False|--no-project=f|--no-project=false) seen="${seen}no-project=false|";;
      --no-project|--no-project=1|--no-project=T|--no-project=TRUE|--no-project=True|--no-project=t|--no-project=true) seen="${seen}no-project=true|";;
      --osv=0|--osv=F|--osv=FALSE|--osv=False|--osv=f|--osv=false) seen="${seen}osv=false|";;
      --osv|--osv=1|--osv=T|--osv=TRUE|--osv=True|--osv=t|--osv=true) seen="${seen}osv=true|";;
      --profile=custom|-p=custom) seen="${seen}profile=custom|";;
      --profile=review|-p=review) seen="${seen}profile=review|";;
      --profile=standard|-p=standard) seen="${seen}profile=standard|";;
      --review=0|--review=F|--review=FALSE|--review=False|--review=f|--review=false) seen="${seen}review=false|";;
      --review|--review=1|--review=T|--review=TRUE|--review=True|--review=t|--review=true) seen="${seen}review=true|";;
      --scan=0|--scan=F|--scan=FALSE|--scan=False|--scan=f|--scan=false) seen="${seen}scan=false|";;
      --scan|--scan=1|--scan=T|--scan=TRUE|--scan=True|--scan=t|--scan=true) seen="${seen}scan=true|";;
      --show-config=0|--show-config=F|--show-config=FALSE|--show-config=False|--show-config=f|--show-config=false) seen="${seen}show-config=false|";;
      --show-config|--show-config=1|--show-config=T|--show-config=TRUE|--show-config=True|--show-config=t|--show-config=true) seen="${seen}show-config=true|";;
      --transport=http) seen="${seen}transport=http|";;
      --transport=stdio) seen="${seen}transport=stdio|";;
    esac
    if [[ -n $prev ]]; then prev=''; continue; fi
    case $arg in
      --) route=''; prev='--'; break;;
      --agent|--approved-sha256|--artifact|--at|--baseline|--bundle|--candidate|--changes|--checks|--claude-home|--codex-home|--concurrency|--config|--copilot-home|--coverage|--current|--cursor-home|--deepseek-home|--download-sha256|--download-timeout|--endpoint|--envelope|--exclude|--exclude-path|--expected-digest|--expires|--external-depth|--external-max-bytes|--external-max-requests|--external-origin|--extract-depth|--extract-entries|--extract-object-size|--extract-objects|--extract-size|--fail-on|--files|--fingerprint|--format|--from|--gemini-home|--git-auth-origin|--git-auth-user|--git-token-env|--grok-home|--harness|--history-dir|--home|--id|--include-path|--kimi-home|--kind|--listen|--llm-api-key-env|--llm-aws-access-key-env|--llm-aws-region|--llm-aws-secret-key-env|--llm-aws-session-token-env|--llm-endpoint|--llm-max-input-bytes|--llm-max-output-tokens|--llm-max-requests|--llm-max-response-bytes|--llm-model|--llm-provider|--llm-timeout|--max-archive-size|--max-bytes|--max-changes|--max-depth|--max-entries|--max-file-size|--max-files|--max-findings|--max-matches-per-rule|--max-operations|--max-pages|--max-size|--mode|--name|--openclaw-home|--opencode-home|--origin|--osv-cache|--osv-cache-max-age|--osv-endpoint|--osv-max-requests|--osv-snapshot-dir|--output|--pack|--pack-key|--pack-publisher|--pack-sha256|--pack-store|--pack-version|--parser-timeout|--per-target-entries|--per-target-files|--per-target-size|--policy|--pr-head|--pr-path|--pr-provider|--previous-digest|--previous-sha256|--profile|--project|--project-id|--public-key|--qwen-home|--reason|--report|--revision|--root|--rotate-from-key-sha256|--rulepack|--rulepack-sha256|--save-candidate|--sha256|--snapshot|--source|--source-id|--state|--state-envelope|--state-key|--stdin|--subject|--target|--target-workers|--timeout|--token-env|--tool-timeout|--transport|--trial|--version|--workers|--yara|--zcode-home|-a|-b|-c|-f|-i|-k|-o|-p|-r|-s|-t|-v|-w|-y) prev=$arg; continue;;
      -[A-Z]*R*|-R*) arg=--repo;;
    esac
    case "${route:+$route }$arg" in
    'attestation') route='attestation';;
    'attestation verify') route='attestation verify';;
    'baseline') route='baseline';;
    'baseline approve') route='baseline approve';;
    'baseline create') route='baseline create';;
    'baseline renew') route='baseline renew';;
    'capabilities') route='capabilities';;
    'classify') route='classify';;
    'compare') route='compare';;
    'compare --repo') route='compare --repo';;
    'completion') route='completion';;
    'completion bash') route='completion bash';;
    'completion fish') route='completion fish';;
    'completion zsh') route='completion zsh';;
    'config') route='config';;
    'config init') route='config init';;
    'config show') route='config show';;
    'config validate') route='config validate';;
    'discover') route='discover';;
    'doctor') route='doctor';;
    'generate') route='generate';;
    'generate config-schema') route='generate config-schema';;
    'generate docs') route='generate docs';;
    'generate schema') route='generate schema';;
    'help') route='help';;
    'integrations') route='integrations';;
    'integrations export') route='integrations export';;
    'integrations list') route='integrations list';;
    'knowledge') route='knowledge';;
    'mcp') route='mcp';;
    'mcp snapshot') route='mcp snapshot';;
    'pack') route='pack';;
    'pack activate') route='pack activate';;
    'pack audit') route='pack audit';;
    'pack create') route='pack create';;
    'pack import') route='pack import';;
    'pack inspect') route='pack inspect';;
    'pack inspect --type') route='pack inspect --type';;
    'pack inspect --type rules') route='pack inspect --type rules';;
    'pack rollback') route='pack rollback';;
    'pack trial') route='pack trial';;
    'pack update') route='pack update';;
    'policy') route='policy';;
    'policy shadow') route='policy shadow';;
    'profiles') route='profiles';;
    'registry') route='registry';;
    'registry compare') route='registry compare';;
    'registry fetch') route='registry fetch';;
    'rules') route='rules';;
    'rules list') route='rules list';;
    'scan') route='scan';;
    'scan --repo') route='scan --repo';;
    'snapshot') route='snapshot';;
    'snapshot compare') route='snapshot compare';;
    'snapshot create') route='snapshot create';;
    'snapshot inspect') route='snapshot inspect';;
    'state') route='state';;
    'state approve') route='state approve';;
    'state history') route='state history';;
    'state inspect') route='state inspect';;
    'version') route='version';;
      *) if [[ $arg != -?* ]]; then route=''; prev='--'; break; fi;;
    esac
  done
  case "$route${prev:+ $prev}" in
    '') choices='attestation baseline capabilities classify compare completion config discover doctor generate help integrations knowledge mcp pack policy profiles registry rules scan snapshot state version';;
    'attestation') choices='verify';;
    'attestation verify') choices='--artifact --envelope --format --help --public-key --subject -f -h';;
    'attestation verify --format') choices='json yaml';;
    'attestation verify -f') choices='json yaml';;
    'baseline') choices='approve create renew';;
    'baseline approve') choices='--dry-run --expires --fingerprint --format --from --help --output --reason -d -f -h -o';;
    'baseline approve --format') choices='json yaml';;
    'baseline approve -f') choices='json yaml';;
    'baseline create') choices='--dry-run --expires --format --from --help --output --reason -d -f -h -o';;
    'baseline create --format') choices='json yaml';;
    'baseline create -f') choices='json yaml';;
    'baseline renew') choices='--dry-run --expires --fingerprint --format --from --help --output --reason -d -f -h -o';;
    'baseline renew --format') choices='json yaml';;
    'baseline renew -f') choices='json yaml';;
    'capabilities') choices='--format --help -f -h';;
    'capabilities --format') choices='json yaml';;
    'capabilities -f') choices='json yaml';;
    'classify') choices='--allow-source-upload --help --llm-allow-loopback --llm-api-key-env --llm-endpoint --llm-max-requests --llm-model --llm-timeout -h';;
    'compare') choices='--allow-baseline-globs --allow-osv-network --allow-source-upload --approved-sha256 --baseline --checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --format --harness --help --help-all --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-changes --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --pr-head --pr-path --pr-provider --pretty --profile --quality-review --repo --report --review --rulepack --rulepack-sha256 --show-config --target-workers --timeout --workers --yara -R -b -c -f -h -o -p -r -t -w -y';;
    'compare --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'compare --coverage') choices='conservative selected';;
    'compare --fail-on') choices='critical high info low medium';;
    'compare --format') choices='auto json markdown pretty sarif text yaml';;
    'compare --harness') choices='agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'compare --llm-provider') choices='anthropic anthropic-proxy bedrock chat-completions';;
    'compare --pr-provider') choices='github gitlab';;
    'compare --profile') choices='custom review standard';;
    'compare --repo') choices='--changes --checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --files --format --help --help-all --max-archive-size --max-changes --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --parser-timeout --per-target-entries --per-target-files --per-target-size --policy --pr-head --pr-path --pr-provider --pretty --profile --project-id --report --show-config --target-workers --timeout --workers -A -c -f -h -o -p -r -t -w';;
    'compare --repo --changes') choices='activation all';;
    'compare --repo --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'compare --repo --coverage') choices='conservative selected';;
    'compare --repo --fail-on') choices='critical high info low medium';;
    'compare --repo --files') choices='activation all';;
    'compare --repo --format') choices='auto json markdown pretty sarif text yaml';;
    'compare --repo --pr-provider') choices='github gitlab';;
    'compare --repo --profile') choices='custom standard';;
    'compare --repo -f') choices='auto json markdown pretty sarif text yaml';;
    'compare --repo -p') choices='custom standard';;
    'compare -f') choices='auto json markdown pretty sarif text yaml';;
    'compare -p') choices='custom review standard';;
    'completion') choices='bash fish zsh';;
    'config') choices='init show validate';;
    'config show') choices='--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --defaults --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --format --git --git-auth-origin --git-auth-user --git-token-env --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target-workers --timeout --workers --yara -G -b -c -f -h -p -t -w -y';;
    'config show --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'config show --coverage') choices='conservative selected';;
    'config show --fail-on') choices='critical high info low medium';;
    'config show --format') choices='json yaml';;
    'config show --harness') choices='agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'config show --llm-provider') choices='anthropic anthropic-proxy bedrock chat-completions';;
    'config show --profile') choices='custom review standard';;
    'config show -f') choices='json yaml';;
    'config show -p') choices='custom review standard';;
    'config validate') choices='--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --format --git --git-auth-origin --git-auth-user --git-token-env --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target-workers --timeout --workers --yara -G -b -c -f -h -p -t -w -y';;
    'config validate --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'config validate --coverage') choices='conservative selected';;
    'config validate --fail-on') choices='critical high info low medium';;
    'config validate --format') choices='json yaml';;
    'config validate --harness') choices='agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'config validate --llm-provider') choices='anthropic anthropic-proxy bedrock chat-completions';;
    'config validate --profile') choices='custom review standard';;
    'config validate -f') choices='json yaml';;
    'config validate -p') choices='custom review standard';;
    'discover') choices='--agent --claude-home --codex-home --copilot-home --cursor-home --deepseek-home --exclude-path --format --gemini-home --grok-home --help --home --include-path --kimi-home --kind --max-bytes --max-depth --max-entries --no-project --openclaw-home --opencode-home --output --project --qwen-home --scan --snapshot --system --timeout --zcode-home -a -f -h -k -o -s -t';;
    'discover --agent') choices='all claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'discover --format') choices='json text yaml';;
    'discover --kind') choices='agent channel command hook lsp-server mcp-server plugin rule skill tool workflow';;
    'discover -a') choices='all claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'discover -f') choices='json text yaml';;
    'discover -k') choices='agent channel command hook lsp-server mcp-server plugin rule skill tool workflow';;
    'doctor') choices='--format --help --timeout -f -h -t';;
    'doctor --format') choices='json text yaml';;
    'doctor -f') choices='json text yaml';;
    'generate') choices='config-schema docs schema';;
    'integrations') choices='export list';;
    'integrations export') choices='--bundle --format --help --output -f -h -o';;
    'integrations export --bundle') choices='agent-skill claude-code codex opencode pi review-materials';;
    'integrations export --format') choices='json yaml';;
    'integrations export -f') choices='json yaml';;
    'integrations list') choices='--format --help -f -h';;
    'integrations list --format') choices='json yaml';;
    'integrations list -f') choices='json yaml';;
    'knowledge') choices='--format --help --mode -f -h';;
    'knowledge --format') choices='json yaml';;
    'knowledge --mode') choices='assessment discovery intent proposal_assessment quality tool_consistency';;
    'knowledge -f') choices='json yaml';;
    'mcp') choices='--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --concurrency --config --coverage --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --git --git-auth-origin --git-auth-user --git-token-env --harness --help --listen --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --origin --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target --target-workers --timeout --token-env --tool-timeout --transport --workers --yara -G -b -c -h -p -t -w -y snapshot';;
    'mcp --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'mcp --coverage') choices='conservative selected';;
    'mcp --fail-on') choices='critical high info low medium';;
    'mcp --harness') choices='agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'mcp --llm-provider') choices='anthropic anthropic-proxy bedrock chat-completions';;
    'mcp --profile') choices='custom review standard';;
    'mcp --transport') choices='http stdio';;
    'mcp -p') choices='custom review standard';;
    'mcp snapshot') choices='--help --output --source-id -h -o';;
    'pack') choices='activate audit create import inspect rollback trial update';;
    'pack activate') choices='--help --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --previous-sha256 --rotate-from-key-sha256 -h';;
    'pack audit') choices='--help --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version -h';;
    'pack create') choices='--help --id --output --version --yara -h -o -v -y';;
    'pack import') choices='--help --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version -h -o';;
    'pack inspect') choices='--help --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --type -h';;
    'pack inspect --type') choices='rules';;
    'pack inspect --type rules') choices='--format --help --sha256 -f -h';;
    'pack inspect --type rules --format') choices='json yaml';;
    'pack inspect --type rules -f') choices='json yaml';;
    'pack rollback') choices='--help --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --previous-sha256 --rotate-from-key-sha256 -h';;
    'pack trial') choices='--changes --coverage --fail-on --help --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --report -h -r';;
    'pack trial --changes') choices='activation all';;
    'pack trial --coverage') choices='conservative selected';;
    'pack trial --fail-on') choices='critical high info low medium';;
    'pack update') choices='--allow-network --download-sha256 --help --origin --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --previous-sha256 --rotate-from-key-sha256 --source -h';;
    'policy') choices='shadow';;
    'policy shadow') choices='--at --current --format --help --report --trial -f -h -r';;
    'policy shadow --format') choices='json text yaml';;
    'policy shadow -f') choices='json text yaml';;
    'profiles') choices='--format --help -f -h';;
    'profiles --format') choices='json yaml';;
    'profiles -f') choices='json yaml';;
    'registry') choices='compare fetch';;
    'registry compare') choices='--format --help --output -f -h -o';;
    'registry compare --format') choices='json yaml';;
    'registry compare -f') choices='json yaml';;
    'registry fetch') choices='--allow-download --allow-loopback --endpoint --help --latest --max-bytes --max-pages --name --output -h -o';;
    'rules') choices='list';;
    'rules list') choices='--all --format --help -f -h';;
    'rules list --format') choices='json yaml';;
    'rules list -f') choices='json yaml';;
    'scan') choices='--allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --download-allow-loopback --download-sha256 --download-timeout --environment --exclude --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --format --git --git-auth-origin --git-auth-user --git-token-env --harness --help --help-all --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --pretty --profile --quality-review --repo --report --review --revision --rulepack --rulepack-sha256 --show-config --stdin --target-workers --timeout --workers --yara -E -G -R -b -c -f -h -i -o -p -r -t -w -y';;
    'scan --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'scan --coverage') choices='conservative selected';;
    'scan --fail-on') choices='critical high info low medium';;
    'scan --format') choices='auto json markdown pretty sarif text yaml';;
    'scan --harness') choices='agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'scan --llm-provider') choices='anthropic anthropic-proxy bedrock chat-completions';;
    'scan --profile') choices='custom review standard';;
    'scan --repo') choices='--checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --files --format --help --help-all --history-dir --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --parser-timeout --per-target-entries --per-target-files --per-target-size --policy --pretty --profile --project-id --report --save-candidate --show-config --state --state-envelope --state-key --target-workers --timeout --workers -A -c -f -h -o -p -r -t -w';;
    'scan --repo --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'scan --repo --coverage') choices='conservative selected';;
    'scan --repo --fail-on') choices='critical high info low medium';;
    'scan --repo --files') choices='activation all';;
    'scan --repo --format') choices='auto json markdown pretty sarif text yaml';;
    'scan --repo --profile') choices='custom standard';;
    'scan --repo -f') choices='auto json markdown pretty sarif text yaml';;
    'scan --repo -p') choices='custom standard';;
    'scan -f') choices='auto json markdown pretty sarif text yaml';;
    'scan -p') choices='custom review standard';;
    'snapshot') choices='compare create inspect';;
    'snapshot compare') choices='--allow-baseline-globs --allow-osv-network --allow-source-upload --baseline --candidate --checks --config --coverage --empty --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --format --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-changes --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --report --review --root --rulepack --rulepack-sha256 --save-candidate --snapshot --source-diff --target-workers --timeout --workers --yara -b -c -f -h -o -p -r -s -t -w -y';;
    'snapshot compare --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'snapshot compare --coverage') choices='conservative selected';;
    'snapshot compare --fail-on') choices='critical high info low medium';;
    'snapshot compare --format') choices='auto json markdown sarif text yaml';;
    'snapshot compare --harness') choices='agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'snapshot compare --llm-provider') choices='anthropic anthropic-proxy bedrock chat-completions';;
    'snapshot compare --profile') choices='custom review standard';;
    'snapshot compare -f') choices='auto json markdown sarif text yaml';;
    'snapshot compare -p') choices='custom review standard';;
    'snapshot create') choices='--allow-baseline-globs --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --format --harness --help --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --output --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --report --review --root --rulepack --rulepack-sha256 --snapshot --target-workers --timeout --workers --yara -b -c -f -h -o -p -r -s -t -w -y';;
    'snapshot create --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'snapshot create --coverage') choices='conservative selected';;
    'snapshot create --fail-on') choices='critical high info low medium';;
    'snapshot create --format') choices='auto json markdown sarif text yaml';;
    'snapshot create --harness') choices='agent-skills auto claude-code codex copilot-cli cursor deepseek-harness gemini-cli grok-cli kimi-code openclaw opencode qwen-code zcode';;
    'snapshot create --llm-provider') choices='anthropic anthropic-proxy bedrock chat-completions';;
    'snapshot create --profile') choices='custom review standard';;
    'snapshot create -f') choices='auto json markdown sarif text yaml';;
    'snapshot create -p') choices='custom review standard';;
    'snapshot inspect') choices='--format --help --snapshot -f -h -s';;
    'snapshot inspect --format') choices='json text yaml';;
    'snapshot inspect -f') choices='json text yaml';;
    'state') choices='approve history inspect';;
    'state approve') choices='--candidate --checks --config --coverage --expected-digest --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --files --help --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --output --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version --parser-timeout --per-target-entries --per-target-files --per-target-size --policy --previous-digest --profile --project-id --target-workers --timeout --workers -A -c -h -o -p -t -w';;
    'state approve --checks') choices='none patterns python python,yaml,toml,yara,patterns toml yaml yara';;
    'state approve --coverage') choices='conservative selected';;
    'state approve --fail-on') choices='critical high info low medium';;
    'state approve --files') choices='activation all';;
    'state approve --profile') choices='custom standard';;
    'state approve -p') choices='custom standard';;
    'state history') choices='--help --history-dir --project-id -h';;
  esac
  case $route in
    'baseline approve')
      repeatable=' --fingerprint '
      if [[ $seen == *'|dry-run=false|'* ]]; then blocked="$blocked --format=yaml -f=yaml "; fi
      ;;
    'baseline create')
      if [[ $seen == *'|dry-run=false|'* ]]; then blocked="$blocked --format=yaml -f=yaml "; fi
      ;;
    'baseline renew')
      repeatable=' --fingerprint '
      if [[ $seen == *'|dry-run=false|'* ]]; then blocked="$blocked --format=yaml -f=yaml "; fi
      ;;
    'compare')
      repeatable=' --report -r '
      if [[ $seen == *'|@allow-baseline-globs|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@allow-osv-network|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@allow-source-upload|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@approved-sha256|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@baseline|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@harness|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-allow-loopback|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-api-key-env|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock --repo -R "; fi
      if [[ $seen == *'|@llm-aws-access-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-aws-region|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-aws-secret-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-aws-session-token-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-endpoint|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-input-bytes|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-output-tokens|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-requests|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-response-bytes|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-model|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-provider|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-timeout|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-allow-loopback|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-cache|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-cache-max-age|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-endpoint|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-max-requests|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-snapshot-dir|'* ]]; then blocked="$blocked --allow-osv-network --repo -R "; fi
      if [[ $seen == *'|@output|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|@quality-review|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@repo|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@report|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|@review|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@rulepack|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y "; fi
      if [[ $seen == *'|@rulepack-sha256|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y "; fi
      if [[ $seen == *'|@yara|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --rulepack --rulepack-sha256 -R "; fi
      if [[ $seen == *'|allow-osv-network=true|'* ]]; then blocked="$blocked --osv-snapshot-dir "; fi
      if [[ $seen == *'|allow-source-upload=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=review --profile=standard -p=review -p=standard "; fi
      if [[ $seen == *'|checks=without-yara|'* ]]; then blocked="$blocked --rulepack --rulepack-sha256 --yara -y "; fi
      if [[ $seen == *'|format=markdown|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=pretty|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=sarif|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|llm-provider=anthropic|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=anthropic-proxy|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=bedrock|'* ]]; then blocked="$blocked --llm-api-key-env "; fi
      if [[ $seen == *'|llm-provider=chat-completions|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|profile=review|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara --repo -R "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|review=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|show-config=true|'* ]]; then blocked="$blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r "; fi
      ;;
    'compare --repo')
      repeatable=' --report -r '
      if [[ $seen == *'|@output|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|@pack|'* ]]; then blocked="$blocked --pack-store --policy "; fi
      if [[ $seen == *'|@pack-key|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-publisher|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-sha256|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-store|'* ]]; then blocked="$blocked --pack --policy "; fi
      if [[ $seen == *'|@pack-version|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@policy|'* ]]; then blocked="$blocked --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version "; fi
      if [[ $seen == *'|@report|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=standard -p=standard "; fi
      if [[ $seen == *'|format=markdown|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=pretty|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=sarif|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|show-config=true|'* ]]; then blocked="$blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r "; fi
      ;;
    'config show')
      repeatable=' --external-origin '
      if [[ $seen == *'|@allow-baseline-globs|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@allow-download|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@allow-osv-network|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@allow-source-upload|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@baseline|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@checks|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@config|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@coverage|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@defaults|'* ]]; then blocked="$blocked --allow-baseline-globs --allow-download --allow-osv-network --allow-source-upload --baseline --checks --config --coverage --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --extract-depth --extract-entries --extract-object-size --extract-objects --extract-size --fail-on --follow-external --git --git-auth-origin --git-auth-user --git-token-env --harness --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --max-archive-size --max-entries --max-file-size --max-files --max-findings --max-matches-per-rule --max-operations --max-size --osv --osv-allow-loopback --osv-cache --osv-cache-max-age --osv-endpoint --osv-max-requests --osv-snapshot-dir --parser-timeout --per-target-entries --per-target-files --per-target-size --profile --quality-review --review --rulepack --rulepack-sha256 --target-workers --timeout --workers --yara -G -b -c -p -t -w -y "; fi
      if [[ $seen == *'|@download-allow-loopback|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@download-timeout|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@external-depth|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@external-max-bytes|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@external-max-requests|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@external-origin|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@extract-depth|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@extract-entries|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@extract-object-size|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@extract-objects|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@extract-size|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@fail-on|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@follow-external|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@git|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@git-auth-origin|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@git-auth-user|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@git-token-env|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@harness|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-allow-loopback|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-api-key-env|'* ]]; then blocked="$blocked --defaults --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock "; fi
      if [[ $seen == *'|@llm-aws-access-key-env|'* ]]; then blocked="$blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-region|'* ]]; then blocked="$blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-secret-key-env|'* ]]; then blocked="$blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-session-token-env|'* ]]; then blocked="$blocked --defaults --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-endpoint|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-max-input-bytes|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-max-output-tokens|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-max-requests|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-max-response-bytes|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-model|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-provider|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@llm-timeout|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-archive-size|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-entries|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-file-size|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-files|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-findings|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-matches-per-rule|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-operations|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@max-size|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@osv|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@osv-allow-loopback|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@osv-cache|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@osv-cache-max-age|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@osv-endpoint|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@osv-max-requests|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@osv-snapshot-dir|'* ]]; then blocked="$blocked --allow-osv-network --defaults "; fi
      if [[ $seen == *'|@parser-timeout|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@per-target-entries|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@per-target-files|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@per-target-size|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@profile|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@quality-review|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@review|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@rulepack|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --defaults --yara -y "; fi
      if [[ $seen == *'|@rulepack-sha256|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --defaults --yara -y "; fi
      if [[ $seen == *'|@target-workers|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@timeout|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@workers|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|@yara|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --defaults --rulepack --rulepack-sha256 "; fi
      if [[ $seen == *'|allow-download=false|'* ]]; then blocked="$blocked --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env -G "; fi
      if [[ $seen == *'|allow-osv-network=true|'* ]]; then blocked="$blocked --osv-snapshot-dir "; fi
      if [[ $seen == *'|allow-source-upload=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=review --profile=standard -p=review -p=standard "; fi
      if [[ $seen == *'|checks=without-yara|'* ]]; then blocked="$blocked --rulepack --rulepack-sha256 --yara -y "; fi
      if [[ $seen == *'|defaults=false|'* ]]; then blocked="$blocked --defaults "; fi
      if [[ $seen == *'|follow-external=false|'* ]]; then blocked="$blocked --external-depth --external-max-bytes --external-max-requests --external-origin "; fi
      if [[ $seen == *'|llm-provider=anthropic|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=anthropic-proxy|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=bedrock|'* ]]; then blocked="$blocked --llm-api-key-env "; fi
      if [[ $seen == *'|llm-provider=chat-completions|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|profile=review|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|review=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      ;;
    'config validate')
      repeatable=' --external-origin '
      if [[ $seen == *'|@llm-api-key-env|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock "; fi
      if [[ $seen == *'|@llm-aws-access-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-region|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-secret-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-session-token-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@osv-snapshot-dir|'* ]]; then blocked="$blocked --allow-osv-network "; fi
      if [[ $seen == *'|@rulepack|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@rulepack-sha256|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@yara|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256 "; fi
      if [[ $seen == *'|allow-download=false|'* ]]; then blocked="$blocked --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env -G "; fi
      if [[ $seen == *'|allow-osv-network=true|'* ]]; then blocked="$blocked --osv-snapshot-dir "; fi
      if [[ $seen == *'|allow-source-upload=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=review --profile=standard -p=review -p=standard "; fi
      if [[ $seen == *'|checks=without-yara|'* ]]; then blocked="$blocked --rulepack --rulepack-sha256 --yara -y "; fi
      if [[ $seen == *'|follow-external=false|'* ]]; then blocked="$blocked --external-depth --external-max-bytes --external-max-requests --external-origin "; fi
      if [[ $seen == *'|llm-provider=anthropic|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=anthropic-proxy|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=bedrock|'* ]]; then blocked="$blocked --llm-api-key-env "; fi
      if [[ $seen == *'|llm-provider=chat-completions|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|profile=review|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|review=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      ;;
    'discover')
      repeatable=' --exclude-path --include-path --kind --project -k '
      if [[ $seen == *'|@format|'* ]]; then blocked="$blocked --scan --snapshot -s "; fi
      if [[ $seen == *'|@output|'* ]]; then blocked="$blocked --scan --snapshot -s "; fi
      if [[ $seen == *'|@project|'* ]]; then blocked="$blocked --no-project "; fi
      if [[ $seen == *'|@snapshot|'* ]]; then blocked="$blocked --agent=all --format --output --scan -a=all -f -o @project "; fi
      if [[ $seen == *'|agent=all|'* ]]; then blocked="$blocked --snapshot -s "; fi
      if [[ $seen == *'|no-project=true|'* ]]; then blocked="$blocked --project "; fi
      if [[ $seen == *'|project=multiple|'* ]]; then blocked="$blocked --snapshot -s "; fi
      if [[ $seen == *'|scan=true|'* ]]; then blocked="$blocked --format --output --snapshot -f -o -s "; fi
      ;;
    'knowledge')
      if [[ $seen == *'|@mode|'* ]]; then blocked="$blocked --format=yaml -f=yaml "; fi
      if [[ $seen == *'|format=yaml|'* ]]; then blocked="$blocked --mode "; fi
      ;;
    'mcp')
      repeatable=' --external-origin --origin --target '
      if [[ $seen == *'|@listen|'* ]]; then blocked="$blocked --transport=stdio "; fi
      if [[ $seen == *'|@llm-api-key-env|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock "; fi
      if [[ $seen == *'|@llm-aws-access-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-region|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-secret-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-session-token-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@origin|'* ]]; then blocked="$blocked --transport=stdio "; fi
      if [[ $seen == *'|@osv-snapshot-dir|'* ]]; then blocked="$blocked --allow-osv-network "; fi
      if [[ $seen == *'|@rulepack|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@rulepack-sha256|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@token-env|'* ]]; then blocked="$blocked --transport=stdio "; fi
      if [[ $seen == *'|@yara|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256 "; fi
      if [[ $seen == *'|allow-download=false|'* ]]; then blocked="$blocked --download-allow-loopback --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env -G "; fi
      if [[ $seen == *'|allow-osv-network=true|'* ]]; then blocked="$blocked --osv-snapshot-dir "; fi
      if [[ $seen == *'|allow-source-upload=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=review --profile=standard -p=review -p=standard "; fi
      if [[ $seen == *'|checks=without-yara|'* ]]; then blocked="$blocked --rulepack --rulepack-sha256 --yara -y "; fi
      if [[ $seen == *'|follow-external=false|'* ]]; then blocked="$blocked --external-depth --external-max-bytes --external-max-requests --external-origin "; fi
      if [[ $seen == *'|llm-provider=anthropic|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=anthropic-proxy|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=bedrock|'* ]]; then blocked="$blocked --llm-api-key-env "; fi
      if [[ $seen == *'|llm-provider=chat-completions|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|profile=review|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|review=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|transport=http|'* ]]; then blocked="$blocked --transport=stdio "; fi
      if [[ $seen == *'|transport=stdio|'* ]]; then blocked="$blocked --listen --origin --token-env --transport=http "; fi
      ;;
    'pack import')
      if [[ $seen == *'|@pack|'* ]]; then blocked="$blocked --pack-store "; fi
      if [[ $seen == *'|@pack-store|'* ]]; then blocked="$blocked --pack "; fi
      ;;
    'pack trial')
      if [[ $seen == *'|@pack|'* ]]; then blocked="$blocked --pack-store "; fi
      if [[ $seen == *'|@pack-store|'* ]]; then blocked="$blocked --pack "; fi
      ;;
    'scan')
      repeatable=' --exclude --external-origin --report -r '
      if [[ $seen == *'|@allow-baseline-globs|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@allow-download|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@allow-osv-network|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@allow-source-upload|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@baseline|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@download-allow-loopback|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@download-sha256|'* ]]; then blocked="$blocked --git --repo -G -R "; fi
      if [[ $seen == *'|@download-timeout|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@environment|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@exclude|'* ]]; then blocked="$blocked --environment --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --repo --stdin -E -R -i "; fi
      if [[ $seen == *'|@external-depth|'* ]]; then blocked="$blocked --exclude --repo -R "; fi
      if [[ $seen == *'|@external-max-bytes|'* ]]; then blocked="$blocked --exclude --repo -R "; fi
      if [[ $seen == *'|@external-max-requests|'* ]]; then blocked="$blocked --exclude --repo -R "; fi
      if [[ $seen == *'|@external-origin|'* ]]; then blocked="$blocked --exclude --repo -R "; fi
      if [[ $seen == *'|@follow-external|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@git|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@git-auth-origin|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@git-auth-user|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@git-token-env|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@harness|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-allow-loopback|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-api-key-env|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock --repo -R "; fi
      if [[ $seen == *'|@llm-aws-access-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-aws-region|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-aws-secret-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-aws-session-token-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions --repo -R "; fi
      if [[ $seen == *'|@llm-endpoint|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-input-bytes|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-output-tokens|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-requests|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-max-response-bytes|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-model|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-provider|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@llm-timeout|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-allow-loopback|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-cache|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-cache-max-age|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-endpoint|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-max-requests|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@osv-snapshot-dir|'* ]]; then blocked="$blocked --allow-osv-network --repo -R "; fi
      if [[ $seen == *'|@output|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|@quality-review|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@repo|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@report|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|@review|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@revision|'* ]]; then blocked="$blocked --repo -R "; fi
      if [[ $seen == *'|@rulepack|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y "; fi
      if [[ $seen == *'|@rulepack-sha256|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --yara -R -y "; fi
      if [[ $seen == *'|@stdin|'* ]]; then blocked="$blocked --environment --exclude --repo -E -R "; fi
      if [[ $seen == *'|@yara|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --repo --rulepack --rulepack-sha256 -R "; fi
      if [[ $seen == *'|allow-download=false|'* ]]; then blocked="$blocked --download-allow-loopback --download-sha256 --download-timeout --external-depth --external-max-bytes --external-max-requests --external-origin --follow-external --git --git-auth-origin --git-auth-user --git-token-env --revision -G "; fi
      if [[ $seen == *'|allow-osv-network=true|'* ]]; then blocked="$blocked --osv-snapshot-dir "; fi
      if [[ $seen == *'|allow-source-upload=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=review --profile=standard -p=review -p=standard "; fi
      if [[ $seen == *'|checks=without-yara|'* ]]; then blocked="$blocked --rulepack --rulepack-sha256 --yara -y "; fi
      if [[ $seen == *'|environment=true|'* ]]; then blocked="$blocked --exclude --stdin -i "; fi
      if [[ $seen == *'|follow-external=false|'* ]]; then blocked="$blocked --external-depth --external-max-bytes --external-max-requests --external-origin "; fi
      if [[ $seen == *'|follow-external=true|'* ]]; then blocked="$blocked --exclude "; fi
      if [[ $seen == *'|format=markdown|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=pretty|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=sarif|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|git=true|'* ]]; then blocked="$blocked --download-sha256 "; fi
      if [[ $seen == *'|llm-provider=anthropic|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=anthropic-proxy|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=bedrock|'* ]]; then blocked="$blocked --llm-api-key-env "; fi
      if [[ $seen == *'|llm-provider=chat-completions|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|profile=review|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara --repo -R "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|review=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|show-config=true|'* ]]; then blocked="$blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r "; fi
      ;;
    'scan --repo')
      repeatable=' --report -r '
      if [[ $seen == *'|@output|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|@pack|'* ]]; then blocked="$blocked --pack-store --policy "; fi
      if [[ $seen == *'|@pack-key|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-publisher|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-sha256|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-store|'* ]]; then blocked="$blocked --pack --policy "; fi
      if [[ $seen == *'|@pack-version|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@policy|'* ]]; then blocked="$blocked --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version "; fi
      if [[ $seen == *'|@report|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|@save-candidate|'* ]]; then blocked="$blocked --state --state-envelope --state-key "; fi
      if [[ $seen == *'|@state|'* ]]; then blocked="$blocked --save-candidate "; fi
      if [[ $seen == *'|@state-envelope|'* ]]; then blocked="$blocked --save-candidate "; fi
      if [[ $seen == *'|@state-key|'* ]]; then blocked="$blocked --save-candidate "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=standard -p=standard "; fi
      if [[ $seen == *'|format=markdown|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=pretty|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|format=sarif|'* ]]; then blocked="$blocked --show-config "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|show-config=true|'* ]]; then blocked="$blocked --format=markdown --format=pretty --format=sarif --output --report -f=markdown -f=pretty -f=sarif -o -r "; fi
      ;;
    'snapshot compare')
      repeatable=' --report --root -r '
      if [[ $seen == *'|@candidate|'* ]]; then blocked="$blocked --empty --root --save-candidate "; fi
      if [[ $seen == *'|@llm-api-key-env|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock "; fi
      if [[ $seen == *'|@llm-aws-access-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-region|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-secret-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-session-token-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@osv-snapshot-dir|'* ]]; then blocked="$blocked --allow-osv-network "; fi
      if [[ $seen == *'|@root|'* ]]; then blocked="$blocked --candidate --empty "; fi
      if [[ $seen == *'|@rulepack|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@rulepack-sha256|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@save-candidate|'* ]]; then blocked="$blocked --candidate --empty "; fi
      if [[ $seen == *'|@yara|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256 "; fi
      if [[ $seen == *'|allow-osv-network=true|'* ]]; then blocked="$blocked --osv-snapshot-dir "; fi
      if [[ $seen == *'|allow-source-upload=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=review --profile=standard -p=review -p=standard "; fi
      if [[ $seen == *'|checks=without-yara|'* ]]; then blocked="$blocked --rulepack --rulepack-sha256 --yara -y "; fi
      if [[ $seen == *'|empty=true|'* ]]; then blocked="$blocked --candidate --root --save-candidate "; fi
      if [[ $seen == *'|llm-provider=anthropic|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=anthropic-proxy|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=bedrock|'* ]]; then blocked="$blocked --llm-api-key-env "; fi
      if [[ $seen == *'|llm-provider=chat-completions|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|profile=review|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|review=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      ;;
    'snapshot create')
      repeatable=' --report --root -r '
      if [[ $seen == *'|@llm-api-key-env|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-provider=bedrock "; fi
      if [[ $seen == *'|@llm-aws-access-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-region|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-secret-key-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@llm-aws-session-token-env|'* ]]; then blocked="$blocked --llm-api-key-env --llm-provider=anthropic --llm-provider=anthropic-proxy --llm-provider=chat-completions "; fi
      if [[ $seen == *'|@osv-snapshot-dir|'* ]]; then blocked="$blocked --allow-osv-network "; fi
      if [[ $seen == *'|@rulepack|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@rulepack-sha256|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --yara -y "; fi
      if [[ $seen == *'|@yara|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --rulepack --rulepack-sha256 "; fi
      if [[ $seen == *'|allow-osv-network=true|'* ]]; then blocked="$blocked --osv-snapshot-dir "; fi
      if [[ $seen == *'|allow-source-upload=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=review --profile=standard -p=review -p=standard "; fi
      if [[ $seen == *'|checks=without-yara|'* ]]; then blocked="$blocked --rulepack --rulepack-sha256 --yara -y "; fi
      if [[ $seen == *'|llm-provider=anthropic|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=anthropic-proxy|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|llm-provider=bedrock|'* ]]; then blocked="$blocked --llm-api-key-env "; fi
      if [[ $seen == *'|llm-provider=chat-completions|'* ]]; then blocked="$blocked --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env "; fi
      if [[ $seen == *'|profile=review|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      if [[ $seen == *'|review=false|'* ]]; then blocked="$blocked --allow-source-upload --llm-allow-loopback --llm-api-key-env --llm-aws-access-key-env --llm-aws-region --llm-aws-secret-key-env --llm-aws-session-token-env --llm-endpoint --llm-max-input-bytes --llm-max-output-tokens --llm-max-requests --llm-max-response-bytes --llm-model --llm-provider --llm-timeout --profile=review --quality-review --review -p=review "; fi
      ;;
    'state approve')
      if [[ $seen == *'|@pack|'* ]]; then blocked="$blocked --pack-store --policy "; fi
      if [[ $seen == *'|@pack-key|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-publisher|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-sha256|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@pack-store|'* ]]; then blocked="$blocked --pack --policy "; fi
      if [[ $seen == *'|@pack-version|'* ]]; then blocked="$blocked --policy "; fi
      if [[ $seen == *'|@policy|'* ]]; then blocked="$blocked --pack --pack-key --pack-publisher --pack-sha256 --pack-store --pack-version "; fi
      if [[ $seen == *'|checks=subset|'* ]]; then blocked="$blocked --profile=standard -p=standard "; fi
      if [[ $seen == *'|profile=standard|'* ]]; then blocked="$blocked --checks=none --checks=patterns --checks=python --checks=toml --checks=yaml --checks=yara "; fi
      ;;
  esac
  local word filtered=''
  for word in $choices; do
    if [[ -z $prev && $repeatable != *" $word "* && $seen == *"|$word|"* ]]; then continue; fi
    if [[ $word == --* && $blocked == *" @${word#--} "* && $seen == *"|@${word#--}|"* ]]; then continue; fi
    if [[ $blocked != *" ${prev:+$prev=}$word "* ]]; then filtered="$filtered $word"; fi
  done
  choices=$filtered
  COMPREPLY=( $(compgen -W "$choices" -- "${COMP_WORDS[COMP_CWORD]}") )
}
complete -o default -F _scout scout
