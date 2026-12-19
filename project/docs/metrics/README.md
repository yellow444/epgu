# Статистика репозитория

В README трёх проектов показываются просмотры и клонирования за семь завершённых дней UTC из GitHub Traffic API. Публичная [ветка `traffic-badges`](https://github.com/yellow444/epgu/tree/traffic-badges) содержит только сводные числа и дату. Бейдж звёзд читается отдельно из GitHub. Бейдж ZIP в Bell относится к конкретному файлу релиза.

Данные обновляет локальная ежедневная задача. Если машина или GitHub недоступны, остаётся последняя успешная сводка с её датой. Shields может отдать её из кеша.

## Ручное обновление недельных бейджей

Передайте путь к чистому worktree ветки `traffic-badges` в этом репозитории. Скрипт использует существующие GitHub-учётные данные из Git Credential Manager или токен из окружения и публикует только три JSON-файла.

```powershell
python project/scripts/update_repository_traffic.py --publish-weekly <path-to-traffic-badges-worktree>
```

## Датированный снимок за 14 дней

Полный датированный снимок: [`snapshot.json`](./snapshot.json). `uniques` взяты из сводного ответа GitHub, а не получены сложением уникальных посетителей по дням. Первый и последний возвращённые дни хранятся отдельно; GitHub использует UTC.

Публичные Shields endpoints: [`views.json`](./views.json) и [`clones.json`](./clones.json). Секретов, сведений о посетителях, источниках переходов и популярных путях в них нет.

### Обновление вручную

Из каталога `project/`:

```powershell
python scripts/update_repository_traffic.py
git diff -- docs/metrics/
```

Нужен существующий `GH_TOKEN` (либо `GITHUB_TOKEN`) в окружении с доступом к traffic API. Для fine-grained token достаточно выбрать **только этот репозиторий** и `Administration: read`. Не вставляйте токен в README, URL бейджа, аргументы команд или Git. Скрипт его не сохраняет и не меняет настройки репозитория. Обновлённые JSON нужно отдельно опубликовать обычным коммитом.

Сначала читаются и проверяются оба ответа API. При ошибке доступа или некорректном ответе прежние файлы сохраняются. Shields получает только опубликованные числа.

Источники: [GitHub Traffic API](https://docs.github.com/en/rest/metrics/traffic), [доступ и период статистики](https://docs.github.com/en/repositories/viewing-activity-and-data-for-your-repository/viewing-traffic-to-a-repository), [Shields Endpoint](https://shields.io/badges/endpoint-badge).
