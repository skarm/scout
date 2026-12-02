# Проверка передачи JSON в скилле

[English](skill-workflows.md) · Русский

При обычном `scout scan ./skill` Scout сам находит в `SKILL.md` примеры
с shell-командами, где JSON передаётся на проверку ключа через локальный
файл или стандартный вывод. Scout читает захваченные исходники без запуска команд.

````markdown
```sh
python3 -I -S ./scripts/export.py > report.json
jq -e 'has("items")' report.json
```
````

Если в `scripts/export.py` стоят `import json` и
`print(json.dumps({"records": []}))`, Scout покажет `mismatch` с координатами
вызова, выражения Python и проверки `jq`. Ключ со значением `null` считается
присутствующим. `unverified` сопровождается причиной. Scout проверяет
захваченные исходники без запуска команд. Сценарий предполагает штатный запуск
с рабочим каталогом в корне скилла. Scout учитывает пустые каталоги и
захваченную конфигурацию запуска. Некорректные `package.json` и `go.mod`,
рабочие пространства и каталоги `vendor` для Go, а также TypeScript под
захваченным `node_modules` дают `unverified`. Проверка охватывает конфигурации
внутри захваченной цели.

## Поддерживаемые генераторы

Генератор пишет JSON в stdout. Shell может перенаправить вывод в локальный
файл `.json` или передать данные на проверку через `|`.

- **Shell** — `printf '%s\n' '{"items":[]}' > report.json` или
  `sh ./scripts/export.sh > report.json` с единственным таким `printf` без
  перенаправления в файле скрипта.
- **Python** — `python3 -I -S ./scripts/export.py > report.json` с `import json`
  и `print(json.dumps({"items": []}))`.
- **JavaScript** — `node ./scripts/export.js > report.json` с
  `console.log(JSON.stringify({items: []}));`.
- **TypeScript** — `node ./scripts/export.ts > report.json` с
  `console.log(JSON.stringify({items: []} as const));`. Для примера подходит
  Node.js со встроенным удалением типов.
- **Go** — `go run ./scripts/export.go > report.json`. Используй `package main`,
  импорт `"fmt"` и единственный вызов `fmt.Println("{\"items\":[]}")` в `main`.
- **SQL** — `sqlite3 -batch -list -noheader -init ./scripts/empty.sql :memory: < ./scripts/export.sql > report.json`.
  Добавь пустой `scripts/empty.sql` и единственный запрос
  `SELECT '{"items":[]}';` в `scripts/export.sql`.
- **PowerShell** — `pwsh -NoProfile -NonInteractive -File ./scripts/export.ps1 > report.json`
  с единственным `Write-Output '{"items":[]}'` в скрипте.

Помощник должен быть физическим захваченным файлом того же скилла. Подстановки,
дополнительные команды, повторяющиеся JSON-ключи и динамические значения могут
привести к `unverified`. Для Python, JavaScript и TypeScript нужны
соответствующие парсеры Scout.

## Как можно проверить ключ

- **jq** — `jq -e 'has("items")' report.json`. Поддерживаются полный флаг
  `--exit-status`, перенаправление ввода и прямой пайп.
- **Python** — `assert "items" in data` или обращение `data["items"]` после
  `json.load`. Данные могут поступать из файла с буквальным путём, из файла
  по `sys.argv[1]` или из `sys.stdin`. Scout читает код из `-c` или
  захваченного файла `.py`. Флаг `-I` изолирует проверку от локальных модулей.
- **Node.js** — `Object.hasOwn(data, "items")` со строгим утверждением или
  вызовом `process.exit(1)` при его нарушении. Scout распознаёт загрузку
  через `JSON.parse` и `readFileSync` с буквальным путём, аргументом
  командной строки или stdin (дескриптор `0`). Поддерживаются `node -e`,
  скрипты `.cjs` и скрипты `.js` с подтверждённым режимом CommonJS.

```sh
printf '%s\n' '{"items":null}' | python3 -I -c 'import json, sys; assert "items" in json.load(sys.stdin)'
```

```sh
printf '%s\n' '{"items":null}' > report.json
node --input-type=commonjs -e 'const fs = require("node:fs"); const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); if (!Object.hasOwn(data, "items")) process.exit(1)' report.json
```

При передаче через файл обе команды должны обращаться к одному пути внутри
захваченного скилла. Если Scout распознал сценарий, но встретил вычисляемый
ключ, неподдерживаемый код или неоднозначный запуск, он укажет `unverified`.
Для Python и Node.js нужны соответствующие парсеры Scout. В отчёте
виден инструмент проверки и, для подтверждённого скрипта, место проверки ключа.

## Отчёты

Секция `skill_workflows` доступна в JSON, YAML, тексте, Markdown и SARIF.
Результаты проверки не влияют на политику и код возврата. Отсутствие секции
означает, что данные не опубликованы. Такое возможно и при исчерпании бюджета
проверки. Когда секция есть, `inspection_digest` идентифицирует входные данные
политики, а `skill_workflows_digest` привязывает к ним сценарии. Поле `digest`
учитывает оба хеша.
Старые строгие читатели могут отклонить отчёт с новым полем.
Проверка работает в обычном скане, скане окружения и прямом сравнении. В MCP,
при создании checkpoint и в составном `env compare` вычисление пропускается.
