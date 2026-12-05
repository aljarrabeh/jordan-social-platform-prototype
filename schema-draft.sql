-- Run once in a NEW Supabase project. Do not run over v0.1 schema.
begin;
create table public.profiles (id uuid primary key references auth.users(id) on delete cascade, username text unique not null check(username ~ '^[a-z0-9_]{3,24}$'), display_name text not null check(char_length(display_name) between 1 and 60), governorate text not null default 'عمّان', bio text not null default '' check(char_length(bio)<=160), private_account boolean not null default false);
create table public.follows (follower uuid references public.profiles on delete cascade, following uuid references public.profiles on delete cascade, accepted boolean not null default false, primary key(follower,following), check(follower<>following));
create table public.blocks (user_id uuid references public.profiles on delete cascade, target_id uuid references public.profiles on delete cascade, primary key(user_id,target_id), check(user_id<>target_id));
create function public.is_blocked(a uuid,b uuid) returns boolean language sql stable security definer set search_path='' as $$ select exists(select 1 from public.blocks where (user_id=a and target_id=b) or (user_id=b and target_id=a)) $$;
create function public.can_read_author(a uuid) returns boolean language sql stable security definer set search_path='' as $$ select auth.uid() is not null and (a=auth.uid() or (not public.is_blocked(auth.uid(),a) and exists(select 1 from public.profiles p where p.id=a and (not p.private_account or exists(select 1 from public.follows f where f.follower=auth.uid() and f.following=a and f.accepted))))) $$;
create table public.posts (id uuid primary key default gen_random_uuid(), author uuid not null references public.profiles on delete cascade, body text not null check(char_length(body) between 1 and 280), created_at timestamptz not null default now(), parent_id uuid references public.posts on delete cascade);
create table public.likes (user_id uuid references public.profiles on delete cascade, post_id uuid references public.posts on delete cascade, primary key(user_id,post_id));
create table public.reposts (user_id uuid references public.profiles on delete cascade, post_id uuid references public.posts on delete cascade, primary key(user_id,post_id));
create table public.bookmarks (user_id uuid references public.profiles on delete cascade, post_id uuid references public.posts on delete cascade, primary key(user_id,post_id));
create table public.messages (id uuid primary key default gen_random_uuid(), sender uuid not null references public.profiles on delete cascade, recipient uuid not null references public.profiles on delete cascade, body text not null check(char_length(body) between 1 and 2000), created_at timestamptz not null default now(), check(sender<>recipient));
create table public.notifications (id uuid primary key default gen_random_uuid(), recipient uuid not null references public.profiles on delete cascade, actor uuid not null references public.profiles on delete cascade, kind text not null, created_at timestamptz not null default now());
create table public.reports (id uuid primary key default gen_random_uuid(), reporter uuid not null references public.profiles on delete cascade, post_id uuid references public.posts on delete set null, reason text not null check(char_length(reason) between 1 and 500), created_at timestamptz not null default now());
create index on public.posts(author,created_at desc); create index on public.posts(parent_id); create index on public.messages(recipient,created_at desc); create index on public.notifications(recipient,created_at desc);
-- Table privileges and RLS: no anonymous access, no service key in app.
do $$ declare t text; begin foreach t in array array['profiles','follows','blocks','posts','likes','reposts','bookmarks','messages','notifications','reports'] loop execute format('alter table public.%I enable row level security',t); execute format('revoke all on public.%I from anon, authenticated',t); end loop; end $$;
grant select,insert on public.profiles to authenticated; grant update(display_name,governorate,bio,private_account) on public.profiles to authenticated;
grant select,insert,delete on public.follows, public.blocks, public.posts, public.likes, public.reposts, public.bookmarks to authenticated;
grant select,insert on public.messages,public.reports to authenticated; grant select on public.notifications to authenticated;
create policy profiles_read on public.profiles for select to authenticated using(not public.is_blocked(auth.uid(),id));
create policy profiles_insert on public.profiles for insert to authenticated with check(auth.uid()=id);
create policy profiles_update on public.profiles for update to authenticated using(auth.uid()=id) with check(auth.uid()=id);
create policy follows_read on public.follows for select to authenticated using((follower=auth.uid() or following=auth.uid()) and not public.is_blocked(follower,following));
create policy follows_insert on public.follows for insert to authenticated with check(follower=auth.uid() and not accepted and not public.is_blocked(follower,following));
create policy follows_delete on public.follows for delete to authenticated using(follower=auth.uid() or following=auth.uid());
create function public.accept_public_follow() returns trigger language plpgsql security definer set search_path='' as $$ begin if not exists(select 1 from public.profiles where id=new.following and private_account) then update public.follows set accepted=true where follower=new.follower and following=new.following; end if; return new; end $$;
create trigger auto_follow after insert on public.follows for each row execute function public.accept_public_follow();
create function public.accept_follow(requester uuid) returns void language sql security definer set search_path='' as $$ update public.follows set accepted=true where following=auth.uid() and follower=requester and not public.is_blocked(requester,auth.uid()) $$;
create policy blocks_own on public.blocks for all to authenticated using(user_id=auth.uid()) with check(user_id=auth.uid());
create function public.drop_blocked_follows() returns trigger language plpgsql security definer set search_path='' as $$ begin delete from public.follows where (follower=new.user_id and following=new.target_id) or (follower=new.target_id and following=new.user_id); return new; end $$;
create trigger block_cleanup after insert on public.blocks for each row execute function public.drop_blocked_follows();
create function public.can_read_post(post uuid) returns boolean language sql stable security definer set search_path='' as $$
 with recursive ancestors as (select id,author,parent_id from public.posts where id=post union all select p.id,p.author,p.parent_id from public.posts p join ancestors a on p.id=a.parent_id)
 select exists(select 1 from ancestors) and not exists(select 1 from ancestors where not public.can_read_author(author))
$$;
revoke execute on function public.can_read_post(uuid) from public,anon;
grant execute on function public.can_read_post(uuid) to authenticated;
create policy posts_read on public.posts for select to authenticated using(public.can_read_author(author) and (parent_id is null or public.can_read_post(parent_id)));
create policy posts_insert on public.posts for insert to authenticated with check(author=auth.uid() and (parent_id is null or exists(select 1 from public.posts p where p.id=posts.parent_id)));
create policy posts_delete on public.posts for delete to authenticated using(author=auth.uid());
do $$ declare t text; begin foreach t in array array['likes','reposts'] loop execute format('create policy own_or_visible on public.%I for select to authenticated using(user_id=auth.uid() or (not public.is_blocked(auth.uid(),user_id) and exists(select 1 from public.posts p where p.id=post_id)))',t); execute format('create policy add_own on public.%I for insert to authenticated with check(user_id=auth.uid() and exists(select 1 from public.posts p where p.id=post_id))',t); execute format('create policy remove_own on public.%I for delete to authenticated using(user_id=auth.uid())',t); end loop; end $$;
create policy bookmarks_read on public.bookmarks for select to authenticated using(user_id=auth.uid());
create policy bookmarks_add on public.bookmarks for insert to authenticated with check(user_id=auth.uid() and exists(select 1 from public.posts p where p.id=post_id));
create policy bookmarks_delete on public.bookmarks for delete to authenticated using(user_id=auth.uid());
create policy messages_read on public.messages for select to authenticated using((sender=auth.uid() or recipient=auth.uid()) and not public.is_blocked(sender,recipient));
-- Direct messages only between mutually accepted followers.
create function public.can_message(a uuid,b uuid) returns boolean language sql stable security definer set search_path='' as $$ select a=auth.uid() and not public.is_blocked(a,b) and exists(select 1 from public.follows where follower=a and following=b and accepted) and exists(select 1 from public.follows where follower=b and following=a and accepted) $$;
create policy messages_insert on public.messages for insert to authenticated with check(sender=auth.uid() and public.can_message(sender,recipient));
create policy notifications_read on public.notifications for select to authenticated using(recipient=auth.uid() and not public.is_blocked(recipient,actor));
create policy reports_insert on public.reports for insert to authenticated with check(reporter=auth.uid() and exists(select 1 from public.posts p where p.id=post_id));
create policy reports_read on public.reports for select to authenticated using(reporter=auth.uid());
create function public.notify_event() returns trigger language plpgsql security definer set search_path='' as $$ declare who uuid; dest uuid; k text; begin if tg_table_name='follows' then who:=new.follower;dest:=new.following;k:='follow'; elsif tg_table_name='messages' then who:=new.sender;dest:=new.recipient;k:='message'; elsif tg_table_name='posts' then who:=new.author;select author into dest from public.posts where id=new.parent_id;k:='reply'; else who:=new.user_id;select author into dest from public.posts where id=new.post_id;k:=tg_table_name; end if; if dest is not null and who<>dest and not public.is_blocked(who,dest) then insert into public.notifications(recipient,actor,kind) values(dest,who,k); end if;return new;end $$;
create trigger follow_notice after insert on public.follows for each row execute function public.notify_event();
create trigger message_notice after insert on public.messages for each row execute function public.notify_event();
create trigger reply_notice after insert on public.posts for each row execute function public.notify_event();
create trigger like_notice after insert on public.likes for each row execute function public.notify_event();
create trigger repost_notice after insert on public.reposts for each row execute function public.notify_event();
create function public.delete_my_account() returns void language sql security definer set search_path='' as $$ delete from auth.users where id=auth.uid() $$;
-- Limit callable privileged functions; internal triggers do not require client EXECUTE.
revoke execute on function public.is_blocked(uuid,uuid),public.can_read_author(uuid),public.can_message(uuid,uuid),public.accept_follow(uuid),public.delete_my_account(),public.notify_event(),public.accept_public_follow(),public.drop_blocked_follows() from public,anon,authenticated;
grant execute on function public.is_blocked(uuid,uuid),public.can_read_author(uuid),public.can_message(uuid,uuid),public.accept_follow(uuid),public.delete_my_account() to authenticated;
commit;
