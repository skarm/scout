# Проверка передачи JSON в скилле

[English](skill-workflows.md) · Русский

Добавь точный комментарий перед закрытым блоком `sh` или `bash` в `SKILL.md`.
Обычный `scout scan ./skill` проверит этот пример. Между комментарием и блоком
допустимы пустые строки.

````markdown
<!-- scout:check-workflow -->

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

Используй одну команду генерации, затем `jq -e 'has("items")' report.json`.
В обеих командах должен быть один и тот же буквальный путь.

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

## Отчёты

Секция `skill_workflows` доступна в JSON, тексте, Markdown и SARIF.
Результаты проверки не влияют на политику и код возврата. Отсутствие секции
означает, что данные не опубликованы. Такое возможно и при исчерпании бюджета
проверки. Когда секция есть, `inspection_digest` идентифицирует входные данные
политики, а `skill_workflows_digest` привязывает к ним сценарии. Поле `digest`
учитывает оба хеша.
Размеченные отчёты предыдущих версий нужно создать заново.
Старые строгие читатели могут отклонить отчёт с новым полем.
Проверка работает в обычном скане, скане окружения и прямом сравнении. В MCP,
при создании checkpoint и в составном `env compare` вычисление пропускается.
