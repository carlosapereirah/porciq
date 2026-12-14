-- Agrovictoria · esquema para Supabase
-- Personas con acceso
create table if not exists public.miembros(
  email text primary key,
  nombre text not null default '',
  rol text not null default 'encargado' check (rol in ('admin','encargado','trabajador')),
  creado timestamptz not null default now()
);

-- Todos los datos de la app (cerdas, ciclos, lechones, medicamentos, alimento...)
create table if not exists public.docs(
  col text not null,
  id text not null,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  updated_by text default (auth.jwt()->>'email'),
  primary key (col,id)
);
alter table public.docs replica identity full;

create or replace function public.es_miembro() returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.miembros where email = lower(auth.jwt()->>'email'))
$$;
create or replace function public.es_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.miembros where email = lower(auth.jwt()->>'email') and rol = 'admin')
$$;

alter table public.miembros enable row level security;
alter table public.docs enable row level security;

drop policy if exists miembros_leer on public.miembros;
drop policy if exists miembros_admin on public.miembros;
create policy miembros_leer on public.miembros for select to authenticated using (public.es_miembro());
create policy miembros_admin on public.miembros for all to authenticated using (public.es_admin()) with check (public.es_admin());

-- Bodega (medicamentos, alimentos y compras): solo el administrador
create or replace function public.es_bodega(p_col text, p_data jsonb) returns boolean
language sql immutable as $$
  select p_col in ('medicamentos','alimentos') or (p_col in ('movMed','movAli') and coalesce(p_data->>'tipo','') = 'compra')
$$;
drop policy if exists docs_todo on public.docs;
drop policy if exists docs_leer on public.docs;
drop policy if exists docs_crear on public.docs;
drop policy if exists docs_cambiar on public.docs;
drop policy if exists docs_borrar on public.docs;
create policy docs_leer on public.docs for select to authenticated using (public.es_miembro());
create policy docs_crear on public.docs for insert to authenticated
  with check (public.es_admin() or (public.es_miembro() and not public.es_bodega(col, data)));
create policy docs_cambiar on public.docs for update to authenticated
  using (public.es_admin() or (public.es_miembro() and not public.es_bodega(col, data)))
  with check (public.es_admin() or (public.es_miembro() and not public.es_bodega(col, data)));
create policy docs_borrar on public.docs for delete to authenticated
  using (public.es_admin() or (public.es_miembro() and not public.es_bodega(col, data)));

-- Mezcla profunda de JSON (para actualizar solo algunos campos)
create or replace function public.jsonb_merge_deep(a jsonb, b jsonb) returns jsonb
language sql immutable as $$
  select case when jsonb_typeof(a) = 'object' and jsonb_typeof(b) = 'object' then
    (select coalesce(jsonb_object_agg(k,
       case when jsonb_typeof(a->k) = 'object' and jsonb_typeof(b->k) = 'object' then public.jsonb_merge_deep(a->k, b->k)
            when b ? k then b->k else a->k end), '{}'::jsonb)
     from (select jsonb_object_keys(a) k union select jsonb_object_keys(b)) s)
  else b end
$$;

create or replace function public.doc_merge(p_col text, p_id text, p_patch jsonb) returns jsonb
language plpgsql security invoker set search_path = public as $$
declare r jsonb;
begin
  update public.docs set data = public.jsonb_merge_deep(data, p_patch), updated_at = now(), updated_by = auth.jwt()->>'email'
   where col = p_col and id = p_id returning data into r;
  if r is null then raise exception 'no existe' using errcode = 'P0002'; end if;
  return r;
end $$;

-- Solo pueden crear clave los correos que el administrador agregó
create or replace function public.solo_miembros() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not exists(select 1 from public.miembros where email = lower(new.email)) then
    raise exception 'Este correo no tiene acceso';
  end if;
  return new;
end $$;
drop trigger if exists solo_miembros on auth.users;
create trigger solo_miembros before insert on auth.users for each row execute function public.solo_miembros();

-- Cambios en vivo
do $$ begin
  alter publication supabase_realtime add table public.docs;
exception when duplicate_object then null; end $$;

-- Fotos privadas
insert into storage.buckets (id, name, public) values ('fotos','fotos',false) on conflict (id) do nothing;
drop policy if exists fotos_leer on storage.objects;
drop policy if exists fotos_subir on storage.objects;
create policy fotos_leer on storage.objects for select to authenticated using (bucket_id = 'fotos' and public.es_miembro());
create policy fotos_subir on storage.objects for insert to authenticated with check (bucket_id = 'fotos' and public.es_miembro());

-- Permisos de acceso a la API (solo usuarios con sesión; las reglas de arriba deciden qué ve cada uno)
grant usage on schema public to authenticated;
grant select, insert, update, delete on public.docs to authenticated;
grant select, insert, update, delete on public.miembros to authenticated;
grant execute on function public.doc_merge(text,text,jsonb) to authenticated;
grant execute on function public.es_miembro() to authenticated;
grant execute on function public.es_admin() to authenticated;
grant execute on function public.jsonb_merge_deep(jsonb,jsonb) to authenticated;
grant execute on function public.es_bodega(text,jsonb) to authenticated;
revoke all on public.docs from anon;
revoke all on public.miembros from anon;

-- Administrador inicial
insert into public.miembros(email,nombre,rol) values ('correo-del-administrador@ejemplo.com','Administrador','admin')
  on conflict (email) do update set rol = 'admin';
-- Entrada con cédula
alter table public.miembros add column if not exists cedula text unique;
insert into public.miembros(email,nombre,rol,cedula) values ('CEDULA@cedula.porciq.com','Administrador','admin','CEDULA')
  on conflict (email) do update set rol='admin', cedula=excluded.cedula;

-- El administrador puede poner una clave nueva a una persona (no hay correo para recuperarla)
create extension if not exists pgcrypto with schema extensions;
create or replace function public.admin_cambiar_clave(p_email text, p_clave text) returns void
language plpgsql security definer set search_path = public, extensions, auth as $$
begin
  if not public.es_admin() then raise exception 'Solo el administrador'; end if;
  if not exists(select 1 from public.miembros where email = lower(p_email)) then raise exception 'Esa persona no tiene acceso'; end if;
  if length(coalesce(p_clave,'')) < 6 then raise exception 'La clave debe tener minimo 6'; end if;
  update auth.users set encrypted_password = extensions.crypt(p_clave, extensions.gen_salt('bf')), updated_at = now()
   where email = lower(p_email);
  if not found then raise exception 'Esa persona todavia no ha creado su clave'; end if;
end $$;
revoke all on function public.admin_cambiar_clave(text,text) from public, anon;
grant execute on function public.admin_cambiar_clave(text,text) to authenticated;
