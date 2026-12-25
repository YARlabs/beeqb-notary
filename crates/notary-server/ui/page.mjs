// Language and theme of the landing page and the console.
//
// The English text is the key: `t("…")` in scripts, `data-t` on elements. What is not in the
// dictionary stays English; a test finds texts that were forgotten here.

const LS_LANGUAGE = 'notary_ui_language';
const LS_THEME = 'notary_ui_theme';

let language = localStorage.getItem(LS_LANGUAGE) || (navigator.language || '').slice(0, 2);
if (language !== 'ru') language = 'en';

/** The text in the chosen language, with {0}, {1}… replaced by `values`. */
export function t(text, ...values) {
  const found = (language === 'ru' && Object.hasOwn(RU, text) && RU[text]) || text;
  return found.replace(/\{(\d)\}/g, (_, i) => values[i]);
}
export function formatTime(text) {
  const date = new Date(text);
  return Number.isNaN(date.getTime()) ? text : date.toLocaleString(language, { dateStyle: 'medium', timeStyle: 'short' });
}

const originals = new Map();
/** Both sides of the dictionary are part of this program, so they may hold markup. */
function translatePage() {
  document.documentElement.lang = language;
  for (const n of document.querySelectorAll('[data-t]')) {
    if (!originals.has(n)) originals.set(n, n.innerHTML.replace(/\s+/g, ' ').trim());
    n.innerHTML = t(originals.get(n));
  }
}

/** Fills the two selectors of the page; `changed` runs when the texts have changed. */
export function preferences(changed) {
  const option = (value, label, chosen) => new Option(label, value, false, value === chosen);
  const [languages, themes] = ['language', 'theme'].map((id) => document.getElementById(id));
  const showThemes = () => themes.replaceChildren(
    ...[['', t('Theme: system')], ['light', t('Theme: light')], ['dark', t('Theme: dark')]].map(([v, l]) => option(v, l, document.documentElement.dataset.theme || '')));

  const theme = localStorage.getItem(LS_THEME);
  if (theme) document.documentElement.dataset.theme = theme;
  themes.addEventListener('change', () => {
    if (themes.value) document.documentElement.dataset.theme = themes.value;
    else delete document.documentElement.dataset.theme;
    localStorage.setItem(LS_THEME, themes.value);
  });

  languages.replaceChildren(option('en', 'English', language), option('ru', 'Русский', language));
  languages.addEventListener('change', () => {
    language = languages.value;
    localStorage.setItem(LS_LANGUAGE, language);
    translatePage();
    showThemes();
    changed();
  });
  translatePage();
  showThemes();
}

export const RU = {
  'Theme: system': 'Тема: как в системе',
  'Theme: light': 'Тема: светлая',
  'Theme: dark': 'Тема: тёмная',

  // Sections and states
  'console': 'консоль',
  'Documentation': 'Документация',
  'Keys': 'Ключи',
  'Commitments': 'Соглашения',
  'Approvals': 'На подпись',
  'Evidence': 'Доказательства',
  'Mandates': 'Мандаты',
  'Versions': 'Версии',
  'Verify receipt': 'Проверка квитанции',
  'Public log': 'Открытый журнал',
  'Administration': 'Администрирование',
  'independent, free and open source': 'независимый, бесплатный, с открытым кодом',
  'source code': 'исходный код',
  'pending': 'ждёт подписей',
  'active': 'действует',
  'fulfilled': 'исполнено',
  'disputed': 'оспорено',
  'settled': 'спор урегулирован',
  'amended': 'изменено',
  'revoked': 'отозвано',
  'withdrawn': 'снято',
  'expired': 'срок истёк',
  'revoke': 'отозвать',
  'withdraw': 'снять с подписания',
  'bilateral': 'двустороннее',
  'purchase': 'покупка',
  'multilateral': 'многостороннее',
  'unilateral': 'одностороннее',
  'This browser does not support Ed25519/X25519 in WebCrypto. Use a current version of Chrome, Edge, Firefox or Safari, or use the <code>notary</code> CLI.':
    'Этот браузер не поддерживает Ed25519/X25519 в WebCrypto. Откройте страницу в свежей версии Chrome, Edge, Firefox или Safari либо используйте программу <code>notary</code>.',

  // Keys
  'Your keys': 'Ваши ключи',
  'Your key is your identity here: one part signs, another decrypts evidence. Both are generated in this browser, and the secret parts are never sent to the server.':
    'Ключ здесь заменяет вам имя: одна его часть подписывает, другая расшифровывает доказательства. Обе создаются в этом браузере, и секретные части никогда не отправляются на сервер.',
  'Passphrase': 'Пароль',
  'Unlock key': 'Открыть ключ',
  'Signing key (key_id) — give it to the other parties': 'Ключ подписи (key_id) — сообщите его другим сторонам',
  'Encryption key (enc_pubkey) — for sealed evidence': 'Ключ шифрования (enc_pubkey) — для зашифрованных доказательств',
  'Register on this notary': 'Зарегистрировать у нотариуса',
  'Download key file': 'Скачать файл ключа',
  'Rotate key': 'Заменить ключ',
  'Revoke key': 'Отозвать ключ',
  'Forget key on this device': 'Удалить ключ с этого устройства',
  'New key': 'Новый ключ',
  'A lost key cannot be recovered: download a backup. Without a passphrase, anyone with access to this browser profile can sign as you.':
    'Потерянный ключ восстановить нельзя: скачайте копию. Без пароля любой, у кого есть доступ к этому профилю браузера, сможет подписывать за вас.',
  'Passphrase for the key in this browser and for its backup (recommended)': 'Пароль для ключа в браузере и для его копии (рекомендуется)',
  'Generate new key pair': 'Создать новый ключ',
  'Import a key file': 'Загрузить файл ключа',
  'A backup from this page, or a key file of the <code>notary</code> CLI (<code>~/.notary/keys/*.json</code>), encrypted or not.':
    'Копия с этой страницы или файл ключа программы <code>notary</code> (<code>~/.notary/keys/*.json</code>), зашифрованный или нет.',
  'Key file': 'Файл ключа',
  'Passphrase of the file, if it is encrypted': 'Пароль файла, если он зашифрован',
  'Import': 'Загрузить',
  'Register your key on this notary first (Keys tab).': 'Сначала зарегистрируйте свой ключ у этого нотариуса (вкладка «Ключи»).',
  'Load a key first (Keys tab).': 'Сначала создайте или загрузите ключ (вкладка «Ключи»).',
  'It is stored in this browser encrypted with your passphrase.': 'Он хранится в этом браузере зашифрованным вашим паролем.',
  'It is stored in this browser WITHOUT a passphrase.': 'Он хранится в этом браузере БЕЗ пароля.',
  'key_id must be ed25519:<base64url>': 'key_id должен иметь вид ed25519:<base64url>',
  'enc_pubkey must be x25519:<base64url>': 'enc_pubkey должен иметь вид x25519:<base64url>',
  'there is no secret key in the file': 'в файле нет секретного ключа',
  'the public keys in the file do not belong to the secret ones': 'открытые ключи в файле не соответствуют секретным',
  'this is not a key file': 'это не файл ключа',
  'This key file is encrypted: enter its passphrase and press Import.': 'Файл ключа зашифрован: введите его пароль и нажмите «Загрузить».',
  'Key locked — unlock in Keys': 'Ключ закрыт — откройте его во вкладке «Ключи»',
  'No key loaded': 'Ключа нет',
  'Replace the key stored in this browser? Download a backup of the current key first if you still need it.':
    'Заменить ключ, который хранится в этом браузере? Если он ещё нужен, сначала скачайте его копию.',
  'New key pair generated.': 'Новый ключ создан.',
  'Next: register it on this notary, then download a backup.': 'Дальше: зарегистрируйте его у нотариуса и скачайте копию.',
  'wrong passphrase': 'неверный пароль',
  'the key is encrypted in an unknown way': 'ключ зашифрован неизвестным способом',
  'Key unlocked for this page.': 'Ключ открыт, пока открыта эта страница.',
  'The key is registered on this notary.': 'Ключ зарегистрирован у этого нотариуса.',
  'Key file downloaded, encrypted with your passphrase. The CLI and notary-mcp open it with NOTARY_KEY_PASSPHRASE.':
    'Файл ключа скачан и зашифрован вашим паролем. Программы notary и notary-mcp откроют его с паролем из NOTARY_KEY_PASSPHRASE.',
  'Key file downloaded WITHOUT a passphrase. It contains your private keys: store it offline and never share it.':
    'Файл ключа скачан БЕЗ пароля. В нём ваши секретные ключи: храните его отдельно от компьютера и никому не давайте.',
  'Rotate this key? The old key can sign nothing new; signatures made with it stay valid. A backup of the new key is downloaded first.':
    'Заменить ключ? Старым ключом больше ничего нельзя будет подписать, но прежние подписи останутся действительными. Сначала скачается копия нового ключа.',
  'The key was rotated.': 'Ключ заменён.',
  'Revoke {0}? This cannot be undone. Signatures made before the revocation stay valid; the key can no longer sign anything.':
    'Отозвать {0}? Это нельзя отменить. Прежние подписи останутся действительными, но подписывать этим ключом будет нельзя.',
  'The key is revoked.': 'Ключ отозван.',
  'Remove the key from this browser? Without a backup file it is gone for good.': 'Удалить ключ из этого браузера? Без файла с копией он будет потерян навсегда.',
  'Key removed from this browser.': 'Ключ удалён из этого браузера.',
  'Choose a key file first.': 'Сначала выберите файл ключа.',
  'Imported key {0}.': 'Загружен ключ {0}.',

  // Messages
  'Error: {0}': 'Ошибка: {0}',
  '{0} is not a JSON file': '{0} — это не файл JSON',
  '{0}: nothing entered': '{0}: ничего не введено',
  '{0} is not valid JSON: {1}': '{0}: неверный JSON: {1}',
  'yes': 'да',
  'no': 'нет',
  'any': 'любые',
  'all': 'все',
  'Download': 'Скачать',
  'Remove': 'Убрать',
  'Refresh': 'Обновить',
  'Edit': 'Изменить',
  'Revoke': 'Отозвать',

  // Commitments
  'My commitments': 'Мои соглашения',
  'Show my commitments': 'Показать мои соглашения',
  'Open by ID': 'Открыть по номеру',
  'Open': 'Открыть',
  'Status': 'Состояние',
  'Kind': 'Вид',
  'Label': 'Название',
  'Amount': 'Сумма',
  'Amount: {0}': 'Сумма: {0}',
  'not stated': 'не указана',
  'Valid until': 'Действует до',
  'Quorum': 'Кворум',
  'Amends': 'Изменяет',
  'role': 'роль',
  'key': 'ключ',
  'must sign': 'подпись обязательна',
  'signed': 'подписано',
  'agent, under a mandate': 'агент по мандату',
  'principal of the agent': 'доверитель за агента',
  'in person': 'лично',
  '{0} (you)': '{0} (вы)',
  'not yet': 'ещё нет',
  'Events': 'События',
  'event': 'событие',
  'by': 'кто',
  'reason hash': 'хеш причины',
  'time': 'время',
  'commitment': 'соглашение',
  'kind': 'вид',
  'amount': 'сумма',
  'status': 'состояние',
  'created': 'создано',
  'View': 'Посмотреть',
  'No commitments here.': 'Здесь нет соглашений.',
  'Newest': 'Самые новые',
  'Older': 'Более старые',
  'Enter a commitment_id: sha256: and 64 characters.': 'Введите commitment_id: sha256: и 64 символа.',
  'The notary answered with a different commitment than {0}. Do not sign it, and report this notary.':
    'Нотариус прислал не то соглашение, которое запрошено ({0}). Не подписывайте его и сообщите об этом нотариусе.',
  'Sign as party': 'Подписать как сторона',
  'Approve and sign': 'Одобрить и подписать',
  'Sign this commitment? You have compared its terms with terms_hash.': 'Подписать соглашение? Вы сверили его условия с terms_hash.',
  'You have NOT compared the terms with terms_hash. Your signature confirms terms that this page has not seen. Sign this commitment anyway?':
    'Вы НЕ сверили условия с terms_hash. Ваша подпись подтвердит условия, которых эта страница не видела. Всё равно подписать?',
  'Signed.': 'Подписано.',
  'Verify this receipt': 'Проверить квитанцию',
  'Download receipt': 'Скачать квитанцию',
  'Download commitment': 'Скачать соглашение',
  'Prepare an amendment': 'Подготовить изменение',
  'Record an event': 'Записать событие',
  'Only its hash is sent': 'Отправится только её хеш',
  '"Revoke" takes effect only when every party has recorded it.': 'Отзыв вступит в силу, только когда его запишут все стороны.',
  'Reason (optional)': 'Причина (необязательно)',
  'Sign and record': 'Подписать и записать',
  'Record "{0}" on this commitment? Events are permanent entries in the public log.': 'Записать событие «{0}»? События навсегда остаются в открытом журнале.',
  'Recorded "{0}".': 'Записано: «{0}».',
  'The reason was saved to a file: keep it to prove what the hash stands for.': 'Причина сохранена в файл: он понадобится, чтобы доказать, что стоит за хешем.',
  'Terms proof': 'Файл с условиями',
  '✓ These terms match terms_hash:': '✓ Эти условия соответствуют terms_hash:',
  'This is not a terms proof: it needs terms and salt.': 'Это не файл с условиями: в нём должны быть terms и salt.',
  'These terms do NOT match terms_hash: this commitment is about something else. Do not sign it.':
    'Эти условия НЕ соответствуют terms_hash: соглашение о чём-то другом. Не подписывайте его.',
  'The notary knows only the hash of the terms. Before you sign, load the terms proof (notary-terms-….json) that the other party sent you, and read what it says.':
    'Нотариус знает только хеш условий. Прежде чем подписать, загрузите файл с условиями (notary-terms-….json), который прислала другая сторона, и прочитайте их.',
  'Load the terms proof (notary-terms-….json) to see the terms and to check them against terms_hash.':
    'Загрузите файл с условиями (notary-terms-….json), чтобы увидеть их и сверить с terms_hash.',

  // A new commitment
  'Notarize a new commitment': 'Заверить новое соглашение',
  'The terms never leave this browser: only their salted hash is sent. First the page downloads a <strong>terms proof</strong> (the terms and the salt). Keep it and send it to the other parties: without it nobody can show that these terms match the hash.':
    'Условия не покидают этот браузер: отправляется только их хеш с солью. Сначала страница скачает <strong>файл с условиями</strong> (условия и соль). Сохраните его и отправьте другим сторонам: без него никто не докажет, что хеш относится к этим условиям.',
  'Terms': 'Условия',
  'How to write them': 'Как записать',
  'line by line': 'по строкам',
  'as text': 'текстом',
  'as JSON': 'в JSON',
  'Add a line': 'Добавить строку',
  'Text of the terms': 'Текст условий',
  'Terms (JSON)': 'Условия (JSON)',
  'What': 'Что',
  'e.g. Price': 'например, Цена',
  'Agreed': 'Как договорились',
  'e.g. 1200 EUR': 'например, 1200 EUR',
  'Parties': 'Стороны',
  'Add a party': 'Добавить сторону',
  'Key of the party (key_id)': 'Ключ стороны (key_id)',
  'Role': 'Роль',
  'e.g. buyer': 'например, покупатель',
  'Details': 'Подробности',
  'Quorum: how many signatures are enough': 'Кворум: сколько подписей достаточно',
  'Valid until (your time, optional)': 'Действует до (ваше время, необязательно)',
  'Label (optional; the notary sees it, so nothing sensitive)': 'Название (необязательно; его видит нотариус, поэтому без личного)',
  'Amount (optional; the notary sees it, and the limits of agents apply to it)': 'Сумма (необязательно; её видит нотариус, по ней проверяются лимиты агентов)',
  'Currency': 'Валюта',
  'Amends this commitment (optional)': 'Изменяет это соглашение (необязательно)',
  'This page stores no evidence with a new commitment. To attach sealed, escrowed or public evidence, use the CLI or the agent server.':
    'Эта страница не сохраняет доказательства вместе с новым соглашением. Чтобы приложить их (sealed, escrowed или public), используйте программу notary или сервер агента.',
  'Sign and notarize': 'Подписать и заверить',
  'Sign and notarize?': 'Подписать и заверить?',
  'Enter the terms.': 'Введите условия.',
  'Every line of the terms needs a name and a value.': 'В каждой строке условий нужны название и значение.',
  '"{0}" is in the terms twice.': '«{0}» встречается в условиях дважды.',
  '"{0}" is not a key: it must look like ed25519:… Ask the other party for the key_id from their Keys tab.':
    '«{0}» — это не ключ: он должен иметь вид ed25519:… Попросите у другой стороны key_id из её вкладки «Ключи».',
  'Every party needs a role.': 'У каждой стороны должна быть роль.',
  'Your key must be one of the parties.': 'Ваш ключ должен быть среди сторон.',
  'The quorum must be between 1 and the number of parties.': 'Кворум должен быть от 1 до числа сторон.',
  'The terms proof (terms and salt) is downloaded first. Keep it private and safe.': 'Сначала скачается файл с условиями и солью. Сохраните его и не публикуйте.',
  'Notarized: {0}': 'Заверено: {0}',
  'Send the downloaded terms proof to the other parties, privately. They find the commitment in their Approvals and compare the terms before they sign.':
    'Отправьте скачанный файл с условиями другим сторонам, лично им. Соглашение появится у них во вкладке «На подпись», и перед подписью они сверят условия.',

  // Approvals
  'Commitments that wait for your signature: as a party, or as the principal of an agent whose deal is above its limit. The list renews itself every half a minute.':
    'Соглашения, которые ждут вашей подписи: как стороны или как доверителя агента, чья сделка превысила лимит. Список обновляется сам каждые полминуты.',
  'Review and sign': 'Прочитать и подписать',
  'Nothing waiting for you.': 'Ничего не ждёт вашей подписи.',

  // Evidence
  'Evidence is decrypted in this browser and checked against its <code>evidence_root</code>. The notary cannot read it unless it is public.':
    'Доказательства расшифровываются в этом браузере и сверяются с <code>evidence_root</code>. Нотариус не может их прочитать, если они не открытые.',
  'Released share (only for escrowed evidence)': 'Переданная доля (только для режима escrowed)',
  'Open evidence': 'Открыть доказательства',
  'The evidence does not match its evidence_root.': 'Доказательства не соответствуют своему evidence_root.',
  'evidence_root does not cover the salt of this bundle.': 'evidence_root не учитывает соль этого набора.',
  '✓ The evidence matches evidence_root.': '✓ Доказательства соответствуют evidence_root.',
  'Transcript': 'Переписка',
  'Files': 'Файлы',
  'name': 'имя',
  'type': 'тип',
  'Download the bundle': 'Скачать всё',
  'This evidence is escrowed: any two of its three holders open it together, nobody can alone.':
    'Ключ от этих доказательств разделён: открыть их могут любые двое из трёх держателей вместе, но никто — в одиночку.',
  'To open it, ask another holder to release their share to you, choose the file you get under "Released share", and press Open evidence again.':
    'Чтобы открыть их, попросите другого держателя передать вам его долю, выберите полученный файл в поле «Переданная доля» и снова нажмите «Открыть доказательства».',
  'Agree that another holder opens it': 'Разрешить другому держателю открыть их',
  'Your share is encrypted for that person and saved to a file. Send the file to them; it is of no use to anybody else.':
    'Ваша доля зашифруется для этого человека и сохранится в файл. Отправьте файл ему: больше никому он не пригодится.',
  'Holder': 'Держатель',
  'Release my share': 'Передать мою долю',
  'Release your share to {0}? With it they can read the evidence, and you cannot take it back.':
    'Передать вашу долю {0}? С ней этот человек сможет прочитать доказательства, и отменить это будет нельзя.',
  'Your share was saved to a file. Send it to {0}.': 'Ваша доля сохранена в файл. Отправьте его {0}.',
  'Enter an evidence_root: sha256: and 64 characters.': 'Введите evidence_root: sha256: и 64 символа.',
  'this was not encrypted for your key, or it is damaged': 'это зашифровано не для вашего ключа или повреждено',
  'this evidence was not encrypted for your key': 'эти доказательства зашифрованы не для вашего ключа',
  'the two shares are the same one': 'это две одинаковые доли',
  'the released share is for other evidence': 'переданная доля относится к другим доказательствам',
  'the evidence is damaged': 'доказательства повреждены',
  'the evidence is escrowed: opening it takes the share of a second holder': 'ключ от доказательств разделён: нужна доля второго держателя',
  'the evidence is not escrowed: a recipient opens it alone': 'ключ от доказательств не разделён: получатель открывает их сам',

  // Mandates
  'My mandates': 'Мои мандаты',
  'Refresh my mandates': 'Обновить список',
  'Issue an agent mandate': 'Выдать мандат агенту',
  'A mandate lets an agent sign for you within limits, once the agent accepts it. Above "Ask me above", or when a commitment states no amount, it waits in your Approvals.':
    'Мандат позволяет агенту подписывать за вас в заданных пределах, когда агент его примет. Если сумма больше порога «Спрашивать меня свыше» или не указана, соглашение ждёт вас во вкладке «На подпись».',
  'Key of the agent (key_id)': 'Ключ агента (key_id)',
  'Max amount (empty: no limit)': 'Предельная сумма (пусто — без предела)',
  'Ask me above (optional)': 'Спрашивать меня свыше (необязательно)',
  'Valid days': 'Срок, дней',
  'Allowed counterparties: keys separated by commas (empty: any)': 'Разрешённые контрагенты: ключи через запятую (пусто — любые)',
  'Schemas separated by commas (empty: any)': 'Схемы через запятую (пусто — любые)',
  'Sign and register mandate': 'Подписать и выдать мандат',
  '{0} must be a positive number': '{0}: нужно положительное число',
  'The currency must be a code such as EUR or USD': 'Валюта указывается кодом, например EUR или USD',
  'The key of the agent must look like ed25519:…': 'Ключ агента должен иметь вид ed25519:…',
  'Valid days must be 1–3650': 'Срок должен быть от 1 до 3650 дней',
  'Choose at least one kind of commitment.': 'Выберите хотя бы один вид соглашений.',
  'Max amount': 'Предельная сумма',
  'Ask me above': 'Спрашивать меня свыше',
  'up to {0} each': 'до {0} каждое',
  'WITHOUT a limit on the amount': 'БЕЗ предела суммы',
  'Sign a mandate for agent {0}? For {1} days it can sign commitments for you, {2}.': 'Подписать мандат для агента {0}? В течение {1} дн. он сможет подписывать соглашения за вас, {2}.',
  'Mandate registered. It takes effect once the agent accepts it.': 'Мандат выдан. Он начнёт действовать, когда агент его примет.',
  'Principal': 'Доверитель',
  'Agent': 'Агент',
  'Kinds': 'Виды',
  'Schemas': 'Схемы',
  'no limit': 'без предела',
  'Counterparties': 'Контрагенты',
  'waiting for the agent to accept': 'ждёт согласия агента',
  'Accept mandate': 'Принять мандат',
  'This mandate is not signed by its principal: not accepting it.': 'Мандат не подписан доверителем, поэтому не принят.',
  'Accept this mandate? From then on your key acts for {0}: it signs as an agent within these limits, never again in its own name, and the principal can see and sign what waits for you.':
    'Принять мандат? С этого момента ваш ключ действует за {0}: он подписывает как агент в этих пределах и никогда больше — от своего имени, а доверитель видит и может подписать то, что ждёт вас.',
  'Revoke mandate': 'Отозвать мандат',
  'Revoke this mandate? The agent loses its authority immediately. This cannot be undone.': 'Отозвать мандат? Агент сразу лишится полномочий. Это нельзя отменить.',
  'No mandates yet.': 'Мандатов пока нет.',

  // Versions
  'Versions of an agreement': 'Версии соглашения',
  'Every edition from the original to the one in force, and amendments that still collect signatures.':
    'Все редакции от первой до действующей и изменения, которые ещё собирают подписи.',
  'commitment_id of any edition': 'commitment_id любой редакции',
  'Show versions': 'Показать версии',
  'in force': 'действует',
  'original': 'первая',
  'Amendments collecting signatures': 'Изменения, которые собирают подписи',

  // Verification
  'Verify a receipt': 'Проверка квитанции',
  'Runs entirely in this browser. The receipt is checked against the published keys of the notary, not against the key written inside it, so a receipt from another or a fake notary fails.':
    'Проверка идёт только в этом браузере. Квитанция сверяется с опубликованными ключами нотариуса, а не с ключом внутри неё, поэтому квитанция чужого или поддельного нотариуса не пройдёт.',
  'Choose or drop files: the receipt and the commitment; also the keys of the notary, mandates, the terms proof, a disclosure or witnesses':
    'Выберите или перетащите файлы: квитанцию и соглашение, а также ключи нотариуса, мандаты, файл с условиями, раскрытое доказательство или свидетелей',
  'Fetch keys from this notary': 'Взять ключи этого нотариуса',
  'Fetch witnesses from this notary': 'Взять свидетелей этого нотариуса',
  'Verify': 'Проверить',
  'What is being checked (paste JSON here if you have no files)': 'Что проверяется (сюда можно вставить JSON, если нет файлов)',
  'Receipt': 'Квитанция',
  'Commitment': 'Соглашение',
  'Keys of the notary': 'Ключи нотариуса',
  'Disclosure proof': 'Раскрытое доказательство',
  'Keys of the notary: its <code>/.well-known/notary</code> document': 'Ключи нотариуса: его документ <code>/.well-known/notary</code>',
  'Mandates — needed when an agent signed': 'Мандаты — нужны, если подписал агент',
  'Terms proof (terms and salt)': 'Файл с условиями (условия и соль)',
  'Disclosure proof of one evidence item': 'Раскрытие одного из доказательств',
  'Trusted witnesses': 'Доверенные свидетели',
  'How many of them must have cosigned': 'Сколько из них должны были подписать',
  'not a file that is needed here': 'такой файл здесь не нужен',
  '{0} key(s) were added since you saved them on {1}: normal after a key rotation.': 'Новых ключей с {1}: {0}. Это нормально после замены ключа.',
  'Keys of {0} saved in this browser.': 'Ключи {0} сохранены в этом браузере.',
  'Using keys of {0} saved on {1}.': 'Используются ключи {0}, сохранённые {1}.',
  'the checkpoint is from the notary "{0}", expected "{1}"': 'контрольная точка принадлежит нотариусу «{0}», а ожидался «{1}»',
  'The keys of the notary are needed: add its /.well-known/notary document or press "Fetch keys from this notary". Without them a receipt only proves that it agrees with itself.':
    'Нужны ключи нотариуса: добавьте его документ /.well-known/notary или нажмите «Взять ключи этого нотариуса». Без них квитанция доказывает только то, что согласуется сама с собой.',
  '✓ the commitment matches its commitment_id': '✓ соглашение соответствует своему commitment_id',
  '✓ log entry #{0} is about this commitment: {1}': '✓ запись журнала №{0} относится к этому соглашению: {1}',
  '✓ the entry is in the log of {0} (tree size {1}, checkpoint {2})': '✓ запись есть в журнале {0} (размер {1}, контрольная точка {2})',
  '✓ the checkpoint is signed by a published key of the notary': '✓ контрольная точка подписана опубликованным ключом нотариуса',
  '✓ signature of {0} ({1})': '✓ подпись {0} ({1})',
  '! still without a signature from {0}': '! ещё нет подписи {0}',
  '✓ the terms match terms_hash': '✓ условия соответствуют terms_hash',
  '✓ the disclosed evidence belongs to evidence_root': '✓ раскрытое доказательство относится к evidence_root',
  'i timestamps of an external authority are attached (check them with its tools)': 'i приложены отметки времени внешней службы (проверяются её средствами)',
  '✓ cosigned by {0} trusted witness(es): {1}': '✓ доверенных свидетелей подписали: {0} ({1})',
  'GENUINE, BUT NOT IN FORCE: not everyone has signed': 'ПОДЛИННОЕ, НО НЕ ДЕЙСТВУЕТ: подписали не все',
  'VALID': 'ВСЁ ВЕРНО',

  // Public log and witnesses
  'This page remembers the last signed checkpoint it saw from this notary and checks that the new log extends the old one. A failure means that the notary showed you a rewritten history.':
    'Страница помнит последнюю подписанную контрольную точку этого нотариуса и проверяет, что новый журнал продолжает старый. Ошибка означает, что нотариус показал вам переписанную историю.',
  'Refresh and check consistency': 'Обновить и проверить целостность',
  'Forget remembered checkpoint': 'Забыть контрольную точку',
  'Remembered checkpoint cleared.': 'Контрольная точка забыта.',
  'the log shrank from {0} to {1} entries': 'журнал уменьшился с {0} до {1} записей',
  '{0} · {1} entries': '{0} · записей: {1}',
  '✓ consistent with the checkpoint you saw on {0} ({1} entries)': '✓ продолжает контрольную точку, которую вы видели {0} (записей: {1})',
  'History check FAILED: {0}. The notary may be showing a rewritten log. Keep your receipts and report this checkpoint to independent witnesses.':
    'Проверка истории НЕ ПРОЙДЕНА: {0}. Возможно, нотариус показывает переписанный журнал. Сохраните квитанции и сообщите об этой контрольной точке независимым свидетелям.',
  'First checkpoint seen in this browser — remembered for the next check.': 'Это первая контрольная точка в этом браузере: она запомнена для следующей проверки.',
  'Witnesses that cosigned it: {0}': 'Её подписали свидетели: {0}',
  'entry': 'запись',
  'subject': 'к чему относится',
  'Independent observers that cosign the checkpoints of this server; they never see private terms. To become one, run <code>notary keys generate</code>, send your key to the administrator of this node, then run <code>notary witness run</code>. The checkpoint as a signed note: <a href="/v1/log/checkpoint.txt" target="_blank" rel="noopener"><code>/v1/log/checkpoint.txt</code></a>.':
    'Независимые наблюдатели, которые подписывают контрольные точки этого сервера; условий соглашений они не видят. Чтобы стать свидетелем, выполните <code>notary keys generate</code>, отправьте свой ключ администратору сервера и запустите <code>notary witness run</code>. Контрольная точка в виде signed note: <a href="/v1/log/checkpoint.txt" target="_blank" rel="noopener"><code>/v1/log/checkpoint.txt</code></a>.',
  'No witnesses registered yet.': 'Свидетелей пока нет.',
  'address': 'адрес',
  'Administration: trusted witnesses': 'Администрирование: доверенные свидетели',
  'For the operator of this node. The token is sent with each change and is not stored.': 'Для владельца этого сервера. Токен отправляется с каждым изменением и не сохраняется.',
  'Admin token (NOTARY_ADMIN_TOKEN)': 'Токен администратора (NOTARY_ADMIN_TOKEN)',
  'Add or change a witness': 'Добавить или изменить свидетеля',
  'Key of the witness': 'Ключ свидетеля',
  'Address (optional)': 'Адрес (необязательно)',
  'Save witness': 'Сохранить свидетеля',
  'Revoke the witness "{0}"? Its cosignatures are no longer accepted.': 'Отозвать свидетеля «{0}»? Его подписи больше не будут приниматься.',
  'Witness "{0}" revoked.': 'Свидетель «{0}» отозван.',
  'Witness "{0}" saved.': 'Свидетель «{0}» сохранён.',
  'Notaries this one is a witness of': 'Чей журнал заверяет этот нотариус',
  'Another notary asks for it with <code>NOTARY_WITNESS_URLS</code> in its settings. Each of its checkpoints is cosigned here if it continues the last one.':
    'Другой нотариус просит об этом настройкой <code>NOTARY_WITNESS_URLS</code>. Каждая его контрольная точка подписывается здесь, если она продолжает предыдущую.',
  'The setting <code>NOTARY_WITNESS_POLICY</code> decides about new requests: <code>open</code> agrees at once, <code>approval</code> waits for you here, <code>off</code> refuses.':
    'Что делать с новыми запросами, решает настройка <code>NOTARY_WITNESS_POLICY</code>: <code>open</code> — соглашаться сразу, <code>approval</code> — ждать вашего решения здесь, <code>off</code> — отказывать.',
  'New requests are accepted at once.': 'Новые запросы принимаются сразу.',
  'The administrator approves new requests.': 'Новые запросы одобряет администратор.',
  'New requests are refused.': 'Новые запросы отклоняются.',
  'Nobody has asked yet.': 'Запросов пока не было.',
  'notary': 'нотариус',
  'entries seen': 'видел записей',
  'last cosigned': 'последняя подпись',
  'waiting for approval': 'ждёт одобрения',
  'refused': 'отказано',
  'Agree': 'Согласиться',
  'Refuse': 'Отказать',
  'Stop being the witness of "{0}"? It can ask again only after you allow it here.': 'Перестать быть свидетелем «{0}»? Попросить снова он сможет, только если вы разрешите это здесь.',
  'This notary is now a witness of "{0}".': 'Теперь этот нотариус — свидетель «{0}».',
  'This notary is no longer a witness of "{0}".': 'Этот нотариус больше не свидетель «{0}».',
  'Enter the admin token first.': 'Сначала введите токен администратора.',
  'A witness needs an ID and a key that looks like ed25519:…': 'Свидетелю нужны witness_id и ключ вида ed25519:…',

  // Landing page
  'How it works': 'Как это работает',
  'MCP &amp; Skills': 'MCP и навыки',
  'Quickstart': 'Быстрый старт',
  'Source code': 'Исходный код',
  'Notary keys': 'Ключи нотариуса',
  'Open console': 'Открыть консоль',
  'Open the console': 'Открыть консоль',
  'Read the docs': 'Читать документацию',
  'Independent, free and open source': 'Независимый, бесплатный, с открытым кодом',
  'Prove who agreed to what terms, and not later than when.': 'Докажите, кто, на какие условия и не позднее какого времени согласился.',
  '<strong>beeqb notary</strong> is a standalone notarization service for people, organizations and AI agents. It keeps hashes and signatures, never the terms, writes every step to an append-only public log, and gives each party a receipt that anyone can check offline.':
    '<strong>beeqb notary</strong> — самостоятельная служба заверения для людей, организаций и ИИ-агентов. Она хранит хеши и подписи, но не условия, записывает каждый шаг в открытый журнал, который можно только дополнять, и выдаёт сторонам квитанцию, которую любой проверит без сети.',
  'Notary': 'Нотариус',
  'Log entries': 'Записей в журнале',
  'Default evidence storage': 'Хранение доказательств по умолчанию',
  "The terms stay with the parties. The notary only sees a salted fingerprint and the parties' signatures.":
    'Условия остаются у сторон. Нотариус видит только их отпечаток с солью и подписи сторон.',
  'Hash the terms': 'Хеш условий',
  'Each client computes <code>terms_hash = SHA-256(salt ‖ canonical JSON of the terms)</code>. The text and the salt never leave the parties.':
    'Каждый участник вычисляет <code>terms_hash = SHA-256(соль ‖ канонический JSON условий)</code>. Текст и соль не покидают сторон.',
  'Sign': 'Подпись',
  'Every party signs the commitment with its own Ed25519 key. An AI agent signs only within a mandate that its human principal signed and the agent accepted.':
    'Каждая сторона подписывает соглашение своим ключом Ed25519. ИИ-агент подписывает только в пределах мандата, который подписал человек и принял сам агент.',
  'Log': 'Журнал',
  'The notary appends each signature and event to an RFC 9162 Merkle log and signs a checkpoint of the whole log.':
    'Нотариус добавляет каждую подпись и событие в журнал Меркла (RFC 9162) и подписывает контрольную точку всего журнала.',
  'Verify anywhere': 'Проверка где угодно',
  "The receipt carries the proof that the entry is in the log. Anyone with the notary's public key can check it — no account, no network.":
    'В квитанции есть доказательство, что запись находится в журнале. Проверить его может любой, у кого есть открытый ключ нотариуса, — без учётной записи и без сети.',
  'What you get': 'Что вы получаете',
  'No plaintext on the server': 'Никакого открытого текста на сервере',
  'Only <code>terms_hash</code>, <code>evidence_root</code> and signatures reach the notary. Evidence bundles are <code>sealed</code> by default: encrypted on the client so the notary stores ciphertext it cannot read.':
    'Нотариус получает не условия, а <code>terms_hash</code>, <code>evidence_root</code> и подписи. Доказательства по умолчанию хранятся в режиме <code>sealed</code>: они шифруются у вас, и нотариус не может их прочитать.',
  'Tamper-evident history': 'История, которую не подделать незаметно',
  'The log only grows. Inclusion and consistency proofs, independent witnesses and optional RFC 3161 timestamps make a rewritten history detectable.':
    'Журнал только растёт. Доказательства включения и целостности, независимые свидетели и отметки времени RFC 3161 позволяют обнаружить переписанную историю.',
  'Agents with limits': 'Агенты с ограничениями',
  'A principal signs a mandate with kinds, amounts and counterparties. Above <code>confirm.above</code> the deal waits for the human (<code>422 needs_human</code>).':
    'Человек подписывает мандат с видами сделок, суммами и контрагентами. Свыше <code>confirm.above</code> сделка ждёт человека (<code>422 needs_human</code>).',
  'Amendments and lifecycle': 'Изменения и жизненный цикл',
  'An amendment links to the agreement it changes and needs every original signer. Fulfilled, disputed, settled and revoked are signed events, not editable fields.':
    'Изменение ссылается на прежнее соглашение и требует подписей всех, кто его подписал. Исполнение, спор, урегулирование и отзыв — это подписанные события, а не поля, которые можно поправить.',
  'Offline verification': 'Проверка без сети',
  "<code>receipt.json</code>, <code>commitment.json</code> and the notary's public keys are all it takes: in the browser console, the CLI or any SDK.":
    'Достаточно <code>receipt.json</code>, <code>commitment.json</code> и открытых ключей нотариуса: в консоли браузера, в программе notary или в любом SDK.',
  'Run your own node': 'Свой сервер',
  'Self-host with PostgreSQL, keep the notary key in your KMS or HSM, and cross-sign checkpoints with peer notaries.':
    'Запустите свой сервер с PostgreSQL, храните ключ нотариуса в своём KMS или HSM и обменивайтесь подписями контрольных точек с другими нотариусами.',
  'What beeqb notary does not do': 'Чего beeqb notary не делает',
  '<strong>It does not store your contracts.</strong> If every party loses the terms (or the salt), only the fact, the parties, the time and the hash remain.':
    '<strong>Не хранит ваши договоры.</strong> Если все стороны потеряют условия или соль, останутся только факт, стороны, время и хеш.',
  '<strong>It does not move money.</strong> It is not a payment processor or an escrow account.':
    '<strong>Не переводит деньги.</strong> Это не платёжная система и не эскроу-счёт.',
  '<strong>It does not judge disputes.</strong> It records that a party disputed or settled; deciding who is right is up to the parties, an arbitrator or a court.':
    '<strong>Не решает споры.</strong> Он записывает, что сторона оспорила или урегулировала соглашение; кто прав, решают стороны, арбитр или суд.',
  '<strong>It is not a qualified electronic signature by itself.</strong> Identity is a key; links to a verified person are optional attestations (levels L1–L3) from identity providers.':
    '<strong>Сам по себе не является квалифицированной электронной подписью.</strong> Участник — это ключ; связь с проверенным человеком подтверждают по желанию поставщики удостоверений (уровни L1–L3).',
  'Quick install for AI agents (MCP &amp; Skills)': 'Быстрая установка для ИИ-агентов (MCP и навыки)',
  '1. Give any AI agent full context': '1. Дайте агенту все сведения',
  'Point your agent to <a href="/llm.txt" style="color:var(--gold);"><code><span class="origin">https://beeqb.com</span>/llm.txt</code></a> (also available at <code>/llms.txt</code>) so it can explain beeqb notary, guide setup, and answer any questions.':
    'Дайте агенту ссылку <a href="/llm.txt" style="color:var(--gold);"><code><span class="origin">https://beeqb.com</span>/llm.txt</code></a> (или <code>/llms.txt</code>): он сможет рассказать о beeqb notary, помочь с установкой и ответить на вопросы.',
  '2. Install the Notary Agent Skill (1 command)': '2. Установите навык (одна команда)',
  '3. Connect <code>notary-mcp</code> via <code>npx</code> (no Rust required; keys stay local)': '3. Подключите <code>notary-mcp</code> через <code>npx</code> (Rust не нужен, ключи остаются у вас)',
  'On first use, <code>notary-mcp</code> automatically generates an Ed25519 + X25519 keypair at <code>~/.notary/agent.key</code> (<code>0600</code>) and registers it on the server. Prefer native Rust? Install <code>cargo install --path crates/notary-mcp</code> from the repo.':
    'При первом запуске <code>notary-mcp</code> сам создаёт ключи Ed25519 и X25519 в <code>~/.notary/agent.key</code> (<code>0600</code>) и регистрирует их на сервере. Нужна версия на Rust? Выполните <code>cargo install --path crates/notary-mcp</code> в репозитории.',
  'Get the <code>notary</code> CLI': 'Установите программу <code>notary</code>',
  'Create a key and register it on this notary': 'Создайте ключ и зарегистрируйте его у этого нотариуса',
  'Verify a receipt offline': 'Проверьте квитанцию без сети',
  'Witness': 'Свидетель',
  'Make this notary your witness': 'Сделайте этот сервер своим свидетелем',
  'Do you run your own beeqb notary? Then this server can watch its log. It cosigns every new state of the log and refuses once old entries are rewritten, so your clients need not take your word for it.':
    'У вас свой сервер beeqb notary? Этот сервер может следить за его журналом. Он подписывает каждое новое состояние журнала и откажет, если старые записи перепишут, поэтому вашим клиентам не придётся верить вам на слово.',
  'Name your server after its domain': 'Назовите сервер по его домену',
  '<code>NOTARY_ID</code> must be the domain at which your server answers over HTTPS. That is how we know that the name is yours.':
    'В <code>NOTARY_ID</code> должен быть домен, на котором ваш сервер отвечает по HTTPS. Так мы убеждаемся, что имя принадлежит вам.',
  'Add one setting': 'Добавьте одну настройку',
  'Put this address into <code>NOTARY_WITNESS_URLS</code> and restart your server. It needs version 0.3.1 or later.':
    'Укажите адрес этого сервера в <code>NOTARY_WITNESS_URLS</code> и перезапустите свой. Нужна версия 0.3.1 или новее.',
  'Check the result': 'Проверьте результат',
  'Within a minute after the next entry, <code>witness_cosignatures</code> at <code>/v1/log/checkpoint</code> of your server names this notary.':
    'В течение минуты после новой записи в <code>witness_cosignatures</code> по адресу <code>/v1/log/checkpoint</code> вашего сервера появится этот нотариус.',
  'Settings of your server': 'Настройки вашего сервера',
  'This notary agrees automatically: there is nothing to register and nobody to ask.': 'Этот нотариус соглашается автоматически: регистрироваться и спрашивать разрешения не нужно.',
  'The administrator of this notary approves each request. Until then your server keeps asking.': 'Каждый запрос одобряет администратор этого нотариуса. До этого ваш сервер будет повторять запрос.',
  'The witness sees hashes and signatures of the public log, never the terms of an agreement. All notaries it watches: <a href="/v1/witness/logs"><code>/v1/witness/logs</code></a>.':
    'Свидетель видит только хеши и подписи открытого журнала, но не условия соглашений. Все нотариусы, за которыми он следит: <a href="/v1/witness/logs"><code>/v1/witness/logs</code></a>.',
};
