# API Госуслуг (ЕПГУ) - интеграционное решение

**EPGU** — REST-шлюз и веб-интерфейс для интеграции с API Госуслуг. Помогает выбрать услугу в реестре, подготовить XML, проверить XSD и пройти первую отправку на локальном демо. В комплекте гайд по подключению к ЕПГУ и ЕСИА.

**Внедрение и поддержка** · [Telegram @magnMaks](https://t.me/magnMaks) · [yellow444@gmail.com](mailto:yellow444@gmail.com)

- **От 5 000 ₽** — консультация по КриптоПро/PyCades в Linux, CAdES, XSD или подготовке к TEST/PROD.
- **От 20 000 ₽** — развёртывание шлюза EPGU или Bell на вашем сервере.
- **От 35 000 ₽** — интеграция под ключ с ЕСИА, Госключом, услугами ЕПГУ, 1С или Битрикс24. Работаем и на субподряде.
- **По запросу** — отдельная коммерческая лицензия на веб-часть EPGU и Bell Multi для нескольких организаций. [Условия и порядок заказа](./project/COMMERCIAL.md).

**[Посмотреть интерфейс](./project/docs/epgu-interface.jpg) · [Запустить демо ФССП](./project/epgu/PUBLIC_SINGLE_ORG.md#полный-цикл-одной-командой) · [Запустить веб-интерфейс](./project/api-gosuslugi-client/README.md#локальный-запуск)**

**Выберите инструмент.** EPGU предоставляет REST-шлюз, UI и реестр услуг. [python-epgu](https://github.com/yellow444/python-epgu) даёт SDK для своего Python-кода. [EPGU Bell](https://github.com/yellow444/epgu-bell) выгружает уведомления для 1С, Битрикс24 и других систем.

[![GitHub Stars](https://img.shields.io/github/stars/yellow444/epgu?style=flat&logo=github&label=Stars)](https://github.com/yellow444/epgu)
[![GitHub Forks](https://img.shields.io/github/forks/yellow444/epgu?style=flat&logo=github&label=Forks)](https://github.com/yellow444/epgu/forks)
[![Web: AGPL or commercial agreement](https://img.shields.io/badge/Web-AGPL%20%2F%20Commercial-blue?style=flat)](./project/LICENSING.md)
[![SDK, knowledge, MCP: Apache-2.0](https://img.shields.io/badge/SDK%20%7C%20knowledge%20%7C%20MCP-Apache--2.0-blue?style=flat)](./project/LICENSING.md)
[![Просмотры репозитория за 14 дней, датированный снимок GitHub Traffic](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fyellow444%2Fepgu%2Fmain%2Fproject%2Fdocs%2Fmetrics%2Fviews.json)](./project/docs/metrics/README.md)
[![Клонирования за 14 дней, датированный снимок GitHub Traffic](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fyellow444%2Fepgu%2Fmain%2Fproject%2Fdocs%2Fmetrics%2Fclones.json)](./project/docs/metrics/README.md)

[Как начать подключение к API Госуслуг](https://habr.com/ru/articles/1113364/) · [Тестирование API Госуслуг из Python через PyCades](https://habr.com/ru/articles/793028/).

Автор проекта: **Максим Ситников (yellow444)**. [Лицензии и атрибуция](./project/ATTRIBUTION.md).

**Бесплатная публичная часть:** гайд с кликабельными схемами по ЕПГУ, ЕСИА, СМЭВ,
подписи, MAX и цифровому рублю; ручная подготовка подключения и карточка TEST.
Они работают без входа и без сервера установки. Карточка разбирает ваши отметки,
не проверяя кабинет и не выдавая их за разрешение оператора. Те же знания и
расчёт доступны через HTTP API и MCP (Model Context Protocol).
[Как запустить и что действительно проверено](./project/epgu/PUBLIC_RELEASE_2026-11-07.md).

[Как подключаться бизнесу: гостиницы, готовая и своя ИС, сроки и требования](./project/docs/guides/BUSINESS_ROUTES.md).
[Изменения ЕСИА, API ЕПГУ, MAX и цифрового рубля: сверка 26.11.2026](./project/docs/PLATFORM_CHANGES_2026-11-26.md).
[Границы реализации и актуальность общего гайда UI/HTTP/MCP](./project/docs/IMPLEMENTATION_STATUS.md).

**Проект оказался полезен? Поставьте ⭐ [yellow444/epgu](https://github.com/yellow444/epgu)** — так вы поддержите развитие открытого инструментария для интеграции с Госуслугами. Нашли ошибку или недостающий сценарий? [Создайте issue](https://github.com/yellow444/epgu/issues), не прикладывая персональные данные, API-ключи, PIN-коды и закрытые ключи.

[Быстрый старт](#быстрый-старт) · [Инструкция запуска](./project/docs/HOWTO.md) · [Документация](./project/docs/README.md) · [Python SDK](https://github.com/yellow444/python-epgu) · [Postman](./project/docs/postman) · [О статистике](./project/docs/metrics/README.md)

Исходники, документация и инструменты собраны в [`project/`](./project/). Для работы в редакторе и выполнения команд ниже открывайте этот каталог.

## Что входит

| Каталог | Назначение |
|---|---|
| [`api-gosuslugi-backend/`](./project/api-gosuslugi-backend) | FastAPI-шлюз: ЕСИА, методы ГУСМЭВ, сборка ZIP, валидация XML/XSD, автоматическая отправка частей |
| [`api-gosuslugi-client/`](./project/api-gosuslugi-client) | React-интерфейс; воспроизводимая локальная сборка использует Node.js 24 и `npm ci` |
| [`python-epgu/`](./project/python-epgu) | Публикуемая Python-библиотека `epgu-api`; CryptoPro подключается через отдельный адаптер |
| [`knowledge/`](./project/knowledge) | Общие данные, схемы, поиск, ручной маршрут и правила карточки подключения |
| [`mcp-server/`](./project/mcp-server) | MCP-сервер stdio; штатный профиль `knowledge` только читает знания и рассчитывает карточку |
| [`docs/api_for_gu/`](./project/docs/api_for_gu) | Manifest 28 официальных документов; локальная загрузка и извлечение XML/XSD по URL + SHA-256 |
| [`scripts/`](./project/scripts) | Синхронизация документов, извлечение контрактов, генерация реестра и структурный аудит |

## Контракт отправки

- `region` передаётся при каждом запросе как фактический код ОКАТО пользователя; это не статическая характеристика услуги.
- Для `chunked` backend сам собирает ZIP, делит его на части по 5 000 000 байт, нумерует поля `chunk` с нуля и файлы с `.z001`, затем последовательно отправляет все части.
- `adaptive` выбирает прямой `/push` для допустимого небольшого архива либо `/order` + `/push/chunked`; этот режим используют три верифицированных сценария Госключа и один заблокированный сценарий расшифрования.
- Служебный `submissionContext` используется только локально для согласованной подстановки `{orderId}`/`{guid}` и не пересылается в ЕПГУ.

## Быстрый старт

**Сначала проверить полный цикл без подключения к Госуслугам:**

```powershell
$checkRoot = Join-Path $env:LOCALAPPDATA ('EPGU Public Check ' + [guid]::NewGuid().ToString('N'))
python project/examples/check_single_org.py --output "$checkRoot"
```

Это отдельная установка зависимостей и полный mock-цикл ФССП через HTTP и MCP
для одной синтетической организации. Приватные дополнения, Docker, КриптоПро
и ключи Госуслуг не нужны. Сеть используется только pip при установке.
[Результаты, границы и Linux-команда](./project/epgu/PUBLIC_SINGLE_ORG.md).

Для обычной установки интерфейса и backend:

Не помещайте реальные API-ключи, PIN-коды, сертификаты или контейнеры закрытых ключей в Git.

```powershell
cd project
Copy-Item .env.example .env.local
cd api-gosuslugi-backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 55000
```

Во втором терминале, из корня репозитория:

```powershell
cd project/api-gosuslugi-client
npm ci
$env:HOST='127.0.0.1'
$env:REACT_APP_BACKEND_URL='http://127.0.0.1:55000'
npm start
```

- Frontend: <http://localhost:3000>
- Backend/OpenAPI: <http://localhost:55000/docs>

Оба процесса слушают loopback. Выбранный сертификат и токен ЕСИА хранятся в
глобальном состоянии backend, поэтому текущая конфигурация рассчитана на одного
доверенного оператора и не должна публиковаться в сеть как многопользовательский
сервис.

Публичная установка не содержит проприетарные дистрибутивы КриптоПро CSP и
`pycades`. Без них реестр и неподписывающие функции доступны, а операции подписи
и health-check CryptoPro возвращают `503`. Для реальной подписи нужен отдельно
лицензированный host-runtime с CSP, `pycades`, сертификатом и закрытым ключом.

## Проверка

```bash
python scripts/sync_api_for_gu_docs.py --check
python scripts/extract_api_for_gu_assets.py --check
python scripts/audit_repository.py --check

cd api-gosuslugi-backend
python -m pip install -r requirements-test.txt
python -m pytest -q

cd ../api-gosuslugi-client
npm ci
npm audit --omit=dev --audit-level=high
CI=true npm test -- --watchAll=false --runInBand
npm run lint
CI=true npm run build

cd ../python-epgu
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
python -m build
python -m twine check dist/*
```

Состав публичной поставки и границы проверки описаны в [заметке релиза](./project/epgu/PUBLIC_RELEASE_2026-11-07.md). Самостоятельный прогон описан в [инструкции для одной организации](./project/epgu/PUBLIC_SINGLE_ORG.md).

## Источники и референсы

Авторитетный источник контрактов - [каталог партнёрского портала](https://partners.gosuslugi.ru/catalog/api_for_gu), локальные SHA-256 - в [`docs/api_for_gu/catalog.json`](./project/docs/api_for_gu/catalog.json). Проект [`ofstudio/go-api-epgu`](https://github.com/ofstudio/go-api-epgu) использован как поведенческий Go-референс, но не заменяет актуальные официальные документы и не подтверждает поддержку всех 21 услуг.

При проверке PyPI/GitHub точного Python-аналога для API ЕПГУ/ГУСМЭВ не найдено; одноимённый пакет [`gosuslugi-api`](https://pypi.org/project/gosuslugi-api/) относится к ГИС ЖКХ. Поэтому Python-реализация развивается в [`python-epgu/`](./project/python-epgu).

## Перед публичной публикацией

В текущем индексе `.env` не отслеживается, а `.env.example` содержит только
плейсхолдеры. Реальные ключи, сертификаты и поставки КриптоПро должны оставаться
вне Git. Перед публикацией ветки проверьте ее историю и чистый клон. [Политика безопасности](./.github/SECURITY.md).

## Участие и поддержка

[Как внести вклад](./.github/CONTRIBUTING.md) · [Куда задать вопрос](./.github/SUPPORT.md) ·
[Правила поведения](./.github/CODE_OF_CONDUCT.md) · [Сообщить об уязвимости](./.github/SECURITY.md).
Для ошибок, предложений, документации и вопросов доступны отдельные
[формы issue](https://github.com/yellow444/epgu/issues/new/choose). Не публикуйте
в них секреты и персональные данные.

## Лицензия

SDK epgu-api 0.4.0, knowledge 0.2.0 и MCP 0.2.0 распространяются по Apache-2.0. Для backend и UI можно выбрать публичную AGPL-3.0-or-later либо отдельное коммерческое соглашение на собственный код для закрытого внедрения. Коммерческий вариант не активируется скачиванием репозитория и сохраняет сторонние права. [Карта лицензий](./project/LICENSING.md), [коммерческие условия](./project/COMMERCIAL.md), [проверка прав](./project/legal/RIGHTS_REVIEW.md). Старые версии сохраняют прежние условия.

## Поддержать проект

Дочитали и нашли полезное? Поддержите проект звездой:

[![Поддержать проект: перейти к кнопке Star на GitHub](https://img.shields.io/badge/Support-Star_on_GitHub-ffca28?style=for-the-badge&logo=github&logoColor=black)](https://github.com/yellow444/epgu#start-of-content)

Ссылка возвращает к верхней части репозитория: нажмите **Star** справа вверху. Сам бейдж не ставит звезду автоматически.

## Технические границы

Демо ФССП использует имитацию ответов Госуслуг и запускается без API-ключа. Для живого TEST или PROD нужны допуск ИС к конкретной услуге и учётные данные соответствующего контура. Результаты локальной проверки и приёмку в контуре фиксируем отдельно.

Базовый контракт сверяется со спецификацией API ЕПГУ. См. [источники каталога](./project/docs/api_for_gu/catalog.json) и [разбор спецификации v1.15](./project/docs/SPEC_CHANGES.md).

### Фактический статус услуг

Backend использует версионируемый реестр [`service_profiles.json`](./project/api-gosuslugi-backend/service_profiles.json): 21 профиль описывает источник спецификации, режим отправки, имена документов, подпись, варианты и извлечённые официальные материалы.

- Пять профилей имеют статус `verified` и `available=true`: три сценария Госключа (УНЭП `10000000374`, УКЭП для юридических лиц/ИП `60025907`, УКЭП с сертификатом Федерального казначейства `60080470`) и два заявления ФССП (`60010153`, `10000000352`). Это статус локальной реализации и проверок, а не свидетельство приёмки в TEST/PROD.
- Остальные 16 профилей имеют статус `reference`: они видны в UI вместе с причиной блокировки, но backend запрещает получать их рабочий шаблон и отправлять заявление.
- Для ФССП есть типизированные формы, построитель XML, проверки полей/контрольных цифр, XSD и запрет демонстрационных значений. Приёмка этих двух сценариев в авторизованном контуре пока не подтверждена.
- Внутри `10000000374` проверена только возможность УНЭП; вариант УКЭП физического лица остаётся `reference`, потому что для опубликованного namespace отсутствует XSD. Расшифрование `60079416` также заблокировано из-за противоречий официальных источников.
- Каждый профиль задаёт собственные XML-имена, XSD/валидацию, режим `chunked` или `adaptive` и требования к отделённой CAdES-подписи. XML одной услуги не переиспользуется как шаблон другой.

Полная матрица приведена в [`docs/SERVICES.md`](./project/docs/SERVICES.md). Для перевода справочного профиля в `verified` нужны рабочий шаблон без тестовых персональных данных, XSD/golden-тесты и проверка в соответствующем контуре ЕПГУ.
