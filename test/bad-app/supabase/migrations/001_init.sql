create table public.profiles (id uuid primary key, email text);
alter table public.profiles enable row level security;
create table public.messages (id uuid primary key, body text);
