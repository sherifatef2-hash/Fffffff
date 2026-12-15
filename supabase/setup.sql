create table if not exists public.menu_state (
  id text primary key,
  categories jsonb not null default '[]'::jsonb,
  items jsonb not null default '[]'::jsonb,
  settings jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

insert into public.menu_state (id)
values ('baba-ali')
on conflict (id) do nothing;

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  payload jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.admin_users (
  user_id uuid primary key references auth.users (id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.menu_state enable row level security;
alter table public.orders enable row level security;
alter table public.admin_users enable row level security;

revoke all on public.menu_state, public.orders, public.admin_users from public, anon, authenticated;
grant select on public.menu_state to anon, authenticated;
grant insert, update, delete on public.menu_state to authenticated;
grant insert on public.orders to anon, authenticated;
grant select, delete on public.orders to authenticated;

create or replace function public.is_menu_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.admin_users
    where user_id = auth.uid()
  );
$$;

revoke all on function public.is_menu_admin() from public;
grant execute on function public.is_menu_admin() to authenticated;

drop policy if exists "Public can read menu" on public.menu_state;
drop policy if exists "Only admins update menu" on public.menu_state;
drop policy if exists "Admins manage menu" on public.menu_state;
drop policy if exists "Public can read menu state" on public.menu_state;

create policy "Public can read menu state"
on public.menu_state for select
to anon, authenticated
using (true);

create policy "Admins manage menu"
on public.menu_state for all
to authenticated
using (public.is_menu_admin())
with check (public.is_menu_admin());

drop policy if exists "Anyone can submit orders" on public.orders;
drop policy if exists "Only admins read orders" on public.orders;
drop policy if exists "Admins read orders" on public.orders;
drop policy if exists "Public can submit orders" on public.orders;

create policy "Public can submit orders"
on public.orders for insert
to anon, authenticated
with check (jsonb_typeof(payload) = 'object');

create policy "Admins read orders"
on public.orders for select
to authenticated
using (public.is_menu_admin());

create policy "Admins delete orders"
on public.orders for delete
to authenticated
using (public.is_menu_admin());

create index if not exists orders_created_at_idx
on public.orders (created_at desc);

-- Create the owner account under Authentication > Users first, then replace
-- the email below and run this statement to grant that account admin access.
-- insert into public.admin_users (user_id)
-- select id from auth.users where lower(email) = lower('owner@example.com')
-- on conflict (user_id) do nothing;
