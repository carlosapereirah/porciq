-- Solo el administrador registra ventas de animales (además de compras de bodega)
create or replace function public.es_bodega(p_col text, p_data jsonb) returns boolean
language sql immutable as $$
  select p_col in ('medicamentos','alimentos')
      or (p_col in ('movMed','movAli') and coalesce(p_data->>'tipo','') = 'compra')
      or (p_col = 'eventos' and coalesce(p_data->>'tipo','') in ('ventaPC','ventaCB'))
$$;
