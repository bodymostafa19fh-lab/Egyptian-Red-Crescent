-- حملة «لا للتنمر» — Supabase schema
-- شغّل هذا الملف في Supabase Dashboard > SQL Editor بعد إنشاء المشروع.
-- الجداول العامة المطلوبة: reports, messages, quiz_results, courage.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.reports (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (code ~ '^HL-[A-Z2-9]{4}-[A-Z2-9]{4}$'),
  body text not null check (char_length(btrim(body)) between 1 and 5000),
  severity text not null default 'normal' check (severity in ('normal','important','urgent')),
  status text not null default 'new' check (status in ('new','review','done')),
  created_at timestamptz not null default now()
);

create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  code text not null references public.reports(code) on delete cascade,
  sender text not null check (sender in ('student','admin')),
  body text not null check (char_length(btrim(body)) between 1 and 1200),
  created_at timestamptz not null default now()
);

create table if not exists public.quiz_results (
  id uuid primary key default gen_random_uuid(),
  type text not null check (type in ('bully','victim','witness','normal')),
  created_at timestamptz not null default now()
);

create table if not exists public.courage (
  id uuid primary key default gen_random_uuid(),
  body text not null check (char_length(btrim(body)) between 1 and 300),
  created_at timestamptz not null default now()
);

create index if not exists reports_created_at_idx on public.reports (created_at desc);
create index if not exists reports_severity_status_idx on public.reports (severity, status);
create index if not exists messages_code_created_at_idx on public.messages (code, created_at);
create index if not exists quiz_results_created_at_idx on public.quiz_results (created_at desc);
create index if not exists courage_created_at_idx on public.courage (created_at desc);

alter table public.reports enable row level security;
alter table public.messages enable row level security;
alter table public.quiz_results enable row level security;
alter table public.courage enable row level security;

-- الدور الإداري يأتي حصرياً من app_metadata (لا تستخدم user_metadata).
-- تعطيل التسجيل العام مطلوب؛ الحساب الإداري يُنشأ بالدعوة فقط.
create or replace function public.is_campaign_admin()
returns boolean
language sql stable security definer
set search_path = ''
as $$ select coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin', false) $$;
revoke all on function public.is_campaign_admin() from public, anon;
grant execute on function public.is_campaign_admin() to authenticated;

-- لا توجد سياسات قراءة مباشرة للتقارير أو رسائل الطلاب.
create policy reports_anon_insert on public.reports
  for insert to anon with check (true);
create policy reports_admin_select on public.reports
  for select to authenticated using (public.is_campaign_admin());
create policy reports_admin_update on public.reports
  for update to authenticated using (public.is_campaign_admin()) with check (public.is_campaign_admin());
create policy reports_admin_delete on public.reports
  for delete to authenticated using (public.is_campaign_admin());

create policy messages_admin_select on public.messages
  for select to authenticated using (public.is_campaign_admin());
create policy messages_admin_insert on public.messages
  for insert to authenticated with check (public.is_campaign_admin() and sender = 'admin');
create policy messages_admin_delete on public.messages
  for delete to authenticated using (public.is_campaign_admin());

create policy quiz_anon_insert on public.quiz_results
  for insert to anon with check (true);
create policy quiz_admin_select on public.quiz_results
  for select to authenticated using (public.is_campaign_admin());
create policy quiz_admin_delete on public.quiz_results
  for delete to authenticated using (public.is_campaign_admin());

create policy courage_anon_read on public.courage
  for select to anon, authenticated using (true);
create policy courage_anon_insert on public.courage
  for insert to anon with check (char_length(btrim(body)) between 1 and 300);
create policy courage_admin_insert on public.courage
  for insert to authenticated with check (public.is_campaign_admin());
create policy courage_admin_delete on public.courage
  for delete to authenticated using (public.is_campaign_admin());

grant usage on schema public to anon, authenticated;
grant insert (code, body, severity) on public.reports to anon;
grant select, update, delete on public.reports to authenticated;
grant insert on public.messages to authenticated;
grant select, delete on public.messages to authenticated;
grant insert (type) on public.quiz_results to anon;
grant select, delete on public.quiz_results to authenticated;
grant select on public.courage to anon;
grant insert (body) on public.courage to anon;
grant select, insert, delete on public.courage to authenticated;

-- الطالب يستعلم بواسطة الرمز وحده؛ الدالة لا تعرض محتوى البلاغ إطلاقاً.
create or replace function public.report_status(p_code text)
returns table(code text, status text, created_at timestamptz)
language sql stable security definer
set search_path = public, pg_temp
as $$
  select r.code, r.status, r.created_at
  from public.reports r
  where r.code = upper(btrim(p_code))
  limit 1;
$$;

-- الشات الخاص يُعاد فقط للرمز الصحيح. لا يوجد أي استعلام عام مباشر للرسائل.
create or replace function public.chat_get(p_code text)
returns table(sender text, body text, created_at timestamptz)
language sql stable security definer
set search_path = public, pg_temp
as $$
  select m.sender, m.body, m.created_at
  from public.messages m
  where m.code = upper(btrim(p_code))
    and exists (select 1 from public.reports r where r.code = upper(btrim(p_code)))
  order by m.created_at asc
  limit 300;
$$;

-- الطالب المجهول يرسل برسالة منسوبة student؛ المشرف الموثق المسموح فقط يرسل admin.
create or replace function public.chat_send(p_code text, p_body text)
returns void
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare
  v_sender text;
  v_code text := upper(btrim(coalesce(p_code, '')));
  v_body text := btrim(coalesce(p_body, ''));
begin
  if v_code !~ '^HL-[A-Z2-9]{4}-[A-Z2-9]{4}$' then
    raise exception 'invalid_code';
  end if;
  if char_length(v_body) < 1 or char_length(v_body) > 1200 then
    raise exception 'invalid_message_length';
  end if;
  if not exists (select 1 from public.reports where code = v_code) then
    raise exception 'invalid_code';
  end if;
  if auth.uid() is not null then
    if not public.is_campaign_admin() then raise exception 'not_authorized'; end if;
    v_sender := 'admin';
  else
    v_sender := 'student';
  end if;
  insert into public.messages(code, sender, body) values (v_code, v_sender, v_body);
end;
$$;

revoke all on function public.report_status(text) from public;
revoke all on function public.chat_get(text) from public;
revoke all on function public.chat_send(text,text) from public;
grant execute on function public.report_status(text) to anon, authenticated;
grant execute on function public.chat_get(text) to anon, authenticated;
grant execute on function public.chat_send(text,text) to anon, authenticated;

-- ملاحظة: دوال SECURITY DEFINER تتجاوز RLS عمداً، لكنها لا تقبل إلا الكود السري.
-- رموز البلاغات أسرار لحاملها؛ أنشئها بذاكرة آمنة ولا تشاركها علناً.
