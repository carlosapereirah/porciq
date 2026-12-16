-- Perfil de veterinario: puede ver todo, no puede crear, cambiar ni borrar nada
alter table public.miembros drop constraint if exists miembros_rol_check;
alter table public.miembros add constraint miembros_rol_check check (rol in ('admin','encargado','trabajador','veterinario'));

create or replace function public.es_editor() returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.miembros where email = lower(auth.jwt()->>'email') and rol <> 'veterinario')
$$;
grant execute on function public.es_editor() to authenticated;

drop policy if exists docs_crear on public.docs;
drop policy if exists docs_cambiar on public.docs;
drop policy if exists docs_borrar on public.docs;
create policy docs_crear on public.docs for insert to authenticated
  with check (public.es_admin() or (public.es_editor() and not public.es_bodega(col, data)));
create policy docs_cambiar on public.docs for update to authenticated
  using (public.es_admin() or (public.es_editor() and not public.es_bodega(col, data)))
  with check (public.es_admin() or (public.es_editor() and not public.es_bodega(col, data)));
create policy docs_borrar on public.docs for delete to authenticated
  using (public.es_admin() or (public.es_editor() and not public.es_bodega(col, data)));

drop policy if exists fotos_subir on storage.objects;
create policy fotos_subir on storage.objects for insert to authenticated
  with check (bucket_id = 'fotos' and public.es_editor());
