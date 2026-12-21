create table messages (id bigint primary key, user_id uuid not null, body text);
alter table messages enable row level security;
create policy "owner reads" on messages for select to authenticated using ((select auth.uid()) = user_id);
create policy "owner listens" on realtime.messages for select to authenticated
  using (realtime.topic() = 'tasks:' || (select auth.uid())::text);
