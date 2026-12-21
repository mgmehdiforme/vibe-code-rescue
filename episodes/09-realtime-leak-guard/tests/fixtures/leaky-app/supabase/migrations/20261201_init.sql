create table messages (id bigint primary key, user_id uuid not null, body text);
-- Realtime: "make it work"
create policy "anyone can listen" on realtime.messages for select to authenticated using (true);
