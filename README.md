# РО / ПОРТАЛ — Центр служебной подготовки

Статический фронтенд портала с Supabase Auth, базой материалов, ролями пользователей и административной панелью.

## Уже подключено

- Project URL и публичный Publishable key Supabase сохранены в `config.js`.
- Вход через Supabase Auth.
- Разделы портала: обзор, база материалов, процедуры, штрафы и санкции, RP-конструктор, академия, документы, состав и объявления.
- Управление материалами через RLS.
- Роли пользователей и административная RPC-процедура `admin_update_profile`.
- Edge Function `invite-user` с проверкой активного профиля и полномочий приглашающего.
- Журнал аудита административных изменений.

## Первичная настройка Supabase

1. Открой проект `xsnwkyyksyfrkimajcyn` в Supabase.
2. Перейди в **SQL Editor → New query**.
3. Открой `supabase/schema.sql`, скопируй весь текст, вставь в SQL Editor и нажми **Run**.
4. Открой **Authentication → Users → Add user → Create new user** и создай свою первую учётную запись. Используй свой email и надёжный пароль.
5. Вернись в **SQL Editor** и назначь себе главную роль, заменив email на тот, с которым создал пользователя:

```sql
update public.profiles
set role = 'admin', display_name = 'Главный администратор', updated_at = now()
where email = 'ТВОЙ_EMAIL';
```

Проверь, что запрос обновил ровно одну строку.

## Защита регистрации

В настройках **Authentication → Sign In / Providers → Email** отключи публичную регистрацию (Allow new users to sign up), чтобы аккаунты создавались только администратором через приглашение. Не отключай вход по email и паролю.

## Развёртывание приглашений

Edge Function находится в `supabase/functions/invite-user/index.ts`.

Из корневой папки проекта выполни в терминале:

```bash
npx supabase login
npx supabase link --project-ref xsnwkyyksyfrkimajcyn
npx supabase functions deploy invite-user
```

Для Edge Function создай новый secret key с названием `portal-backend` в Supabase → Project Settings → API Keys. Сохрани его в **Edge Functions → Secrets** под именем `PORTAL_SECRET_KEY`. Значение ключа не добавляй в `config.js`, GitHub или Vercel и не отправляй в чаты. Функция использует его только на сервере.

В **Authentication → URL Configuration** укажи адрес опубликованного сайта как Site URL. Для отправки приглашений на произвольные адреса настрой собственный SMTP в **Project Settings → Authentication → SMTP Settings**; стандартная почта Supabase имеет ограничения.

## Публикация на Vercel

Импортируй репозиторий GitHub в Vercel. Это статический сайт: отдельная команда сборки не нужна, Output Directory — корень проекта (`.`). После публикации добавь URL сайта в Supabase Site URL и Redirect URLs.

## Ключи и безопасность

- `config.js` содержит только URL проекта и публичный `sb_publishable_...` key.
- Никогда не публикуй `sb_secret_...`, старый `service_role` key или пароль базы данных.
- В этой сборке браузер не может напрямую менять роли или статус чужого профиля: для этого используется защищённая RPC-функция с проверкой роли.
- Материалы правового характера не заполнены выдуманными статьями или штрафами. Их нужно добавлять из точных правил вашего игрового проекта.
