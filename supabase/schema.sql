-- РО / ПОРТАЛ: базовая схема Supabase.
-- Выполнять целиком в Supabase Dashboard -> SQL Editor -> New query.
-- Включает RLS и безопасную RPC-процедуру изменения доступа.

create extension if not exists pgcrypto;

do $$ begin
  create type public.app_role as enum (
    'citizen','cadet','officer','senior_officer','instructor',
    'management','deputy_admin','admin'
  );
exception when duplicate_object then null;
end $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text,
  department text,
  role public.app_role not null default 'citizen',
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.content_entries (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  category text not null,
  summary text default '',
  body text not null,
  is_published boolean not null default true,
  created_by uuid references public.profiles(id),
  updated_by uuid references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.audit_logs (
  id bigint generated always as identity primary key,
  actor_id uuid references public.profiles(id),
  action text not null,
  target_type text,
  target_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- Функции проверки вызываются политиками RLS.
create or replace function public.current_role()
returns public.app_role
language sql stable security definer set search_path = ''
as $$
  select p.role from public.profiles p
  where p.id = auth.uid() and p.is_active = true
  limit 1
$$;

create or replace function public.is_active_user()
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.is_active = true
  )
$$;

create or replace function public.can_manage_content()
returns boolean
language sql stable security definer set search_path = ''
as $$
  select coalesce(public.current_role() in ('admin','deputy_admin','management'), false)
$$;

create or replace function public.is_admin()
returns boolean
language sql stable security definer set search_path = ''
as $$
  select coalesce(public.current_role() = 'admin', false)
$$;

-- Профиль создаётся автоматически после создания пользователя в Supabase Auth.
create or replace function public.handle_new_user()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles(id,email,display_name,role,is_active)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'display_name','Новый пользователь'),
    'citizen',
    true
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

-- RLS включён на всех таблицах.
alter table public.profiles enable row level security;
alter table public.content_entries enable row level security;
alter table public.audit_logs enable row level security;

-- Не разрешаем браузеру менять поля профиля напрямую.
-- Изменение ролей/статуса выполняется только через admin_update_profile().
revoke all on table public.profiles from anon, authenticated;
grant select on table public.profiles to authenticated;

drop policy if exists "profiles read by active users" on public.profiles;
create policy "profiles read by active users"
on public.profiles for select to authenticated
using (public.is_active_user());

-- Только активные пользователи читают опубликованные материалы.
revoke all on table public.content_entries from anon, authenticated;
grant select, insert, update, delete on table public.content_entries to authenticated;

drop policy if exists "active users read published content" on public.content_entries;
create policy "active users read published content"
on public.content_entries for select to authenticated
using (public.is_active_user() and (is_published = true or public.can_manage_content()));

drop policy if exists "management insert content" on public.content_entries;
create policy "management insert content"
on public.content_entries for insert to authenticated
with check (public.can_manage_content());

drop policy if exists "management update content" on public.content_entries;
create policy "management update content"
on public.content_entries for update to authenticated
using (public.can_manage_content())
with check (public.can_manage_content());

drop policy if exists "management delete content" on public.content_entries;
create policy "management delete content"
on public.content_entries for delete to authenticated
using (public.can_manage_content());

-- Журнал аудита доступен руководству и администраторам только на чтение.
revoke all on table public.audit_logs from anon, authenticated;
grant select on table public.audit_logs to authenticated;

drop policy if exists "admins read audit" on public.audit_logs;
create policy "admins read audit"
on public.audit_logs for select to authenticated
using (public.current_role() in ('admin','deputy_admin','management'));

-- Изменять звания и доступ могут только admin и deputy_admin.
-- Заместитель не может менять admin/deputy_admin/management.
-- Самому себе нельзя понизить роль или выключить доступ.
create or replace function public.admin_update_profile(
  p_user_id uuid,
  p_role public.app_role default null,
  p_is_active boolean default null,
  p_department text default null
)
returns void
language plpgsql security definer set search_path = ''
as $$
declare
  v_actor_role public.app_role;
  v_target_role public.app_role;
  v_new_role public.app_role;
  v_old_active boolean;
begin
  select p.role into v_actor_role
  from public.profiles p
  where p.id = auth.uid() and p.is_active = true;

  if v_actor_role is null or v_actor_role not in ('admin','deputy_admin') then
    raise exception 'Недостаточно прав для управления пользователями';
  end if;

  select p.role, p.is_active into v_target_role, v_old_active
  from public.profiles p
  where p.id = p_user_id
  for update;

  if not found then
    raise exception 'Пользователь не найден';
  end if;

  v_new_role := coalesce(p_role, v_target_role);

  if v_actor_role = 'deputy_admin' then
    if v_target_role in ('admin','deputy_admin','management')
       or v_new_role in ('admin','deputy_admin','management') then
      raise exception 'Заместитель не может изменять эту роль';
    end if;
  end if;

  if p_user_id = auth.uid() and (
    (p_is_active is false) or
    (p_role is not null and p_role <> v_target_role)
  ) then
    raise exception 'Нельзя отключить или понизить собственную учётную запись';
  end if;

  update public.profiles
  set role = v_new_role,
      is_active = coalesce(p_is_active, is_active),
      department = coalesce(p_department, department),
      updated_at = now()
  where id = p_user_id;

  insert into public.audit_logs(actor_id, action, target_type, target_id, details)
  values (
    auth.uid(),
    'profile_updated',
    'profile',
    p_user_id::text,
    jsonb_build_object(
      'old_role', v_target_role,
      'new_role', v_new_role,
      'old_is_active', v_old_active,
      'new_is_active', coalesce(p_is_active, v_old_active),
      'department_changed', p_department is not null
    )
  );
end;
$$;

-- Запрещаем прямой вызов чувствительных вспомогательных функций анонимными.
revoke all on function public.current_role() from public, anon;
revoke all on function public.is_active_user() from public, anon;
revoke all on function public.can_manage_content() from public, anon;
revoke all on function public.is_admin() from public, anon;
revoke all on function public.admin_update_profile(uuid, public.app_role, boolean, text) from public, anon;
grant execute on function public.current_role() to authenticated;
grant execute on function public.is_active_user() to authenticated;
grant execute on function public.can_manage_content() to authenticated;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.admin_update_profile(uuid, public.app_role, boolean, text) to authenticated;

-- После создания первого пользователя через Authentication -> Users
-- назначьте ему главную роль, выполнив команду ниже с его реальной почтой:
-- update public.profiles
-- set role = 'admin', display_name = 'Главный администратор', updated_at = now()
-- where email = 'ВАША_ПОЧТА';
