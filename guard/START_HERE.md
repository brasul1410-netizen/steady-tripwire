# Tripwire Guard 1.0 · local research preview

## Start on a trusted computer

Unzip to a private folder. Use Python 3.10 or newer. The app itself needs no pip packages. Review the plain-text scripts first. On Windows double-click Start-Windows.cmd. On Mac or Linux open a terminal in the extracted folder and run `python3 -I tripwire.py`. Keep the terminal open. A private local browser console opens. If it does not, use the link in your terminal. Never send or share that link, the temporary configuration or a screenshot of your setup panel.

1. With no agent attached, choose **Use sample**, pin the fictional excerpt and start approvals. Preview Read → send. The read needs consent. Sending is unavailable. Try **Test a read locally**, then deny. Try again, then approve. The local test consumes the slot and discards the response. Stop and start a fresh session before connecting an actual client.
2. The console runs on 127.0.0.1 for 30 minutes. The agent receives neither the console link nor an operator API. One local MCP connection is accepted. Do not run a second client. Closing the browser tab does not stop the app. Stop session or press Ctrl+C in the terminal. Pending requests expire after 45 seconds or when paused. A stop ends broker access and drops its references to excerpts. It cannot erase previously returned data. Close the browser tab too.
3. For a trusted MCP client, open **Connect one MCP client**. The first JSON object shows the stdio configuration. Use only with a separate test profile. The local paths point at this session. Do not put these files under version control or reuse across launches. The connection is deliberately single use. If the client exits, restart both. For Claude Code, use the second configuration as well. Never overwrite your settings. With both files saved in an empty dedicated directory, use the command shown in the console from that directory. Installing, authenticating and paying for any client is separate. This build was tested with the Python MCP SDK and synthetic hook inputs, not a signed-in Claude session.
4. Confirm the visible MCP connection and use a non-sensitive sample first. Ask the client to list tripwire scope, preflight a read of brief followed by a draft, request just brief, then stage a text-only summary. The tool names are scope, preflight, request_excerpt and stage_draft. Only owner-pinned excerpts are eligible. No direct file-reading capability is granted by this server. Check your client's independent permissions before using any data.
5. Optional strict hook. When invoked as configured, it tells Claude Code to deny every PreToolUse request except the four exact Tripwire tool names while connected and armed. A normal return does not pre-approve anything. Check that a direct Read on a harmless dummy file is stopped in the host and visible locally. Unsupported paths or a disabled or broken hook require stopping. Never assume the host will run a hook or honor a refusal. Other agents, subprocesses, remote services, direct network traffic and non-tool behavior are outside scope. No OS isolation or guaranteed interception. Prefer an isolated user account or sandbox with independent network restrictions.

## Boundaries

A trusted owner and OS, private browser and private temporary directory are required. Concurrent untrusted programs with local account access, extensions, malicious clients that can already read your files, host settings, and provider retention are out of scope. Do not use actual credentials, financial or medical data. The agent's host may already have other tools. Guard cannot see its private reasoning, every file opened by other software, or the eventual recipient of a model response.

Selecting an optional UTF-8 file reads it in the local browser. Edit it down before pinning. Only the pinned excerpt and basename go to the local service. Pinning runs a limited pattern check, not comprehensive detection. No folder scan. One read per alias. Up to two releases totalling 6 KiB, maximum 4 KiB each. Approval binds the current immutable excerpt to one pending request. A receipt means bytes allocated for a response, not proof of delivery. Explicitly approved text may be forwarded to a model vendor. Stop does not recall it.

Drafts are untrusted text, one at a time in memory. There is no payment, send, arbitrary write or shell adapter. Preflight only projects a submitted plan. It grants no access. The local console shows the last 150 events, including aliases and some blocked file basenames. Manual JSON export omits targets, file names, excerpt and draft content. Exported time and action metadata may still be sensitive. No telemetry or model API is required by Guard itself. The console is loopback HTTP. Plain text in memory is not guaranteed erased from swap or browser state. The temporary client ticket is distinct from the owner secret and is deleted on normal exit. Kill or crash can leave an inert temporary file.

## Reproduce

Run `python -m unittest test_guard -v` from this folder. For the optional SDK test use a clean virtual environment with mcp==1.29.0 and run `python test_client.py`. The separate browser test is tests/guard.mjs in the repository. Test results distinguish platform-specific runs. Windows double-click launch, macOS and a signed-in model session remain unverified. See /results for current evidence.

## Быстрый старт

Распакуй архив в личную папку. Нужен Python 3.10 или новее. В Windows открой Start-Windows.cmd, в macOS или Linux из этой папки выполни python3 -I tripwire.py. Оставь терминал открытым. Приватную ссылку, конфигурацию и скриншоты настроек никому не отправляй.

Сначала тест без внешнего агента. Use sample → Pin excerpt locally → Start approvals → Preview plan → Test a read locally. Откажи кнопкой Deny. Повторно вызови тест и разреши один раз через Release once. Повторная выдача того же фрагмента будет заблокирована. Stop session завершает работу. Для реального клиента запусти новую сессию.

В разделе Connect one MCP client есть временная конфигурация для одного доверенного клиента. Первую часть сохрани в mcp.json, вторую в guard.json в отдельной пустой папке. Для Claude Code в этой папке используй показанную в консоли команду, если программа уже установлена. Настройки постоянного профиля не заменяй. Проверь запрет прямого чтения на вымышленном примере. Клиент может игнорировать перехватчики. Не выдавай доступ к настоящим секретам. Для подключения к платным моделям действуют условия их провайдеров.

Защита действует внутри подключённых инструментов. Открытый в браузере сайт сам по себе не защищает компьютер. Вне этого канала неизвестно, что прочитал агент и куда он передал данные. Вручную разрешённый фрагмент может попасть к внешнему поставщику модели. Остановка не возвращает уже переданные сведения.

## Optional local observation / Наблюдение

The console uses psutil 7.x when installed. Install in a personal Python environment using python -m pip install psutil==7.2.2 and launch using that same interpreter. Select an agent process YOU own by PID and its expected absolute directory. Paths are sampled as reported by the OS. Open files outside this directory and connected remote endpoints (even local sockets) can pause new Guard releases. This never interrupts a process or closes its connections. For the first 60 seconds and during pending decisions Guard waits at least 20 ms between polls. Thereafter it waits at least 80 ms on Linux or 320 ms elsewhere. Collection time is additional and heavy scans extend the wait. Brief access may vanish entirely between samples. Enumeration can be slow, partial or denied. The tree is limited to the root and 31 descendants, lists to 100 per process and 80 visible rows. Symbolic links, process reuse, children that exit, OS-specific omissions and permissions can all affect coverage. This is not a comprehensive audit log. Keep the local console private.

По желанию установи psutil 7.2.2 в тот же Python. В разделе Observe my process укажи PID своего агента и абсолютный путь к ожидаемой папке. При неожиданном доступе Tripwire может приостановить выдачу фрагментов. Программа не отключает интернет или процесс. Открытия между замерами могут остаться незамеченными.

## Optional profile lock / Отдельный профиль браузера

For an isolated disposable Chromium test profile only. Load the browser folder as an unpacked extension in developer mode. It starts OFF. Pin the extension and open its panel. Before connecting any agent, close prior connections, select Block web requests and confirm the Locked badge. Check a harmless website. Explicit HTTPS hosts permit GET and HEAD, even if a request carries information in the URL. All other covered HTTP(S) and WebSocket requests are blocked. Rules affect the entire profile and persist across restarts. Turn protection off or remove the extension when done. The most recent 60 block matches include destination hostnames in session memory, no paths or request bodies. Logs require the unpacked debug API. DNR does not include all browser traffic, established channels, other profiles, external programs, WebRTC, or every service-worker response. Do not use this experiment in your main profile, with financial accounts or with sensitive data.

Только в отдельном пустом профиле Chromium. В разделе «Расширения» включи режим разработчика, выбери «Загрузить распакованное расширение» и папку browser. Закрой старые вкладки, нажми Block web requests до подключения агента и проверь состояние Locked. Исключения разрешают GET и HEAD на доверенные HTTPS-хосты. Даже через GET можно передать данные. Снятие ограничения — Turn protection off. Не открывай реальные банковские аккаунты для теста.

## Optional folder alarm on Linux

In the local console, choose Folder alarm and paste the absolute path of a private local folder you own. Guard watches direct file opens in that folder with inotify and pauses approvals on an opening or detected loss of the watch. It never attributes this event to a process. An ordinary file viewer can trigger it. No subdirectories. Events can coalesce, the queue can overflow and some filesystems are unsupported. A file has already opened when the alarm is raised. Acknowledge by detaching and investigate before restarting.

Process observer: an outside file can be a legitimate runtime library. While paused, review the full path and PID before explicitly acknowledging it. This applies to that path and PID until the observer sees it disappear or detaches. It does not recognize a replacement between polls. No blanket system file exception is active.

В Linux сигнализация папки реагирует на открытие файлов в одной выбранной папке. Она не устанавливает личность процесса. Любая программа, включая твою, может вызвать тревогу. Вложенные папки не проверяются. Если наблюдатель процесса отметил системный файл, проверь путь и PID перед подтверждением. Не подтверждай незнакомые файлы.


## Incoming requests

The desktop console listens only on loopback. If an incoming POST is rejected by the host, origin, session role or format checks, the console can show the target category and local time. Such a rejection does not identify a bot. This is not a machine-wide firewall. Keep this console off the public internet.

For operators, edge.py supplies opt-in middleware for a separate public read-only WSGI application. Use literal route and label pairs. Example inside your own server code, replacing the example paths with your reviewed inventory:

    from edge import PublicBoundary
    boundary = PublicBoundary(app, {"/guide":"public guide"}, {"/internal":"private records"})
    application = boundary

Serve only the wrapped object behind a trusted front end with HTTPS, body, timeout and connection limits. Never expose the unwrapped app. This permits GET/HEAD on explicitly listed public paths without query or body. Do not register sensitive or stateful handlers. Install authentication separately where needed. The in-memory boundary.events() feed retains up to 150 denials with labels, times and reasons. Keep it private. A fixed minute window tracks server-supplied peer addresses in memory. After three denials or the request budget, remaining requests from that peer in the window are held. Proxies and NAT can group unrelated users. Counts are per worker, reset on restart, and do not stop distributed attacks. Run python test_edge.py for the local example.

## Endpoint evidence

In the private console, a blocked WebFetch request can show a declared hostname. The URL path and query are discarded. During a pending read, a denied direct tool pauses the broker and cancels the pending release. A network peer is an OS observation, a requested host is a proposal, and an approved excerpt can be forwarded by a client. None proves downstream use. The hook cannot identify an account, destination of every transfer, or internal reasoning.

## Offline worker (advanced, optional)

For an agent packaged as a trusted local Docker image, use a separate offline session. Requires Docker Engine running locally with Linux containers. No daemon or model is installed by Tripwire. Review the image and its contents, use synthetic text only. Provide the full local image ID and a single chosen UTF-8 excerpt, for example with shell input redirection on Linux:

    python3 -I offline.py sha256:FULL_LOCAL_IMAGE_ID < sample.txt

The image must have a default non-root text-in/text-out task. It receives the text on stdin, not the host path. No automatic pull, no host file shares, no forwarded shell variables, network set to none, read-only root, writable temporary memory. Maximum input 4 KiB and output 64 KiB. Output is untrusted JSON text. This mode does not connect to MCP, does not cover already running agents, does not report every syscall and cannot run a remote model. Requires a trusted local Docker service and host. Container isolation is not a guarantee against hostile code. test_offline.py is for disposable CI only and builds a fixture image using a public Python base.

По-русски. Первая линия защиты отклоняет недопустимые запросы до обработчика. Локальная консоль показывает попытки доступа к самой консоли. Подключение к другим сайтам через edge.py требует настройки их владельцем. Во второй линии смотри отдельно на имя файла, адрес запрошенного сайта и сетевое подключение. Связь между ними не доказана. Для автономного агента есть ограниченный запуск в Docker. Он не распространяется на уже открытые приложения на ПК.
