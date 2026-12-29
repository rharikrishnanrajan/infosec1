-- Infoveri: database, rules and private storage bucket.
-- Run ONCE in the Supabase SQL Editor on an empty project (cobiuuizvfloffsapjeq).
begin;

do $$ begin
  if to_regclass('public.users') is not null or to_regclass('public.cases') is not null
     or to_regclass('public.audit_log') is not null then
    raise exception 'Tables already exist. Use an empty project, or back up and drop the old tables first.';
  end if;
end $$;

create type user_role as enum ('ADMIN','INVESTIGATING_OFFICER','PROSECUTOR','COURT_CLERK','FORENSIC_ANALYST','AUDITOR');
create type user_status as enum ('ACTIVE','INVITED','DISABLED');
create type classification_level as enum ('PUBLIC','CONFIDENTIAL','SECRET');
create type case_status as enum ('UNDER_INVESTIGATION','CHARGE_SHEET_FILED','IN_COURT','CLOSED');
create type document_type as enum ('FIR','POLICE_REPORT','INVESTIGATION_RECORD','WITNESS_STATEMENT','CHARGE_SHEET',
  'COURT_FILING','EVIDENCE_RECORD','FORENSIC_REPORT','LEGAL_NOTICE','JUDGMENT','MEMO','OTHER');
create type access_level as enum ('VIEW','COMMENT','UPLOAD','EDIT');
create type approval_status as enum ('NOT_REQUESTED','PENDING','APPROVED','REJECTED');

create table departments(
  id uuid primary key default gen_random_uuid(), name text not null unique,
  created_at timestamptz not null default now());

create table users(
  id uuid primary key default gen_random_uuid(), email text not null, password_hash text,
  full_name text not null, badge_id text unique, role user_role not null,
  department_id uuid references departments, status user_status not null default 'INVITED',
  two_factor_enabled boolean not null default false, signing_public_key text, key_fingerprint text,
  failed_login_count int not null default 0, locked_until timestamptz, last_login_at timestamptz,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create unique index users_email_ci on users(lower(email));

create table retention_policies(
  id uuid primary key default gen_random_uuid(), name text not null unique,
  applies_to document_type[] not null, retention_years int check (retention_years > 0),
  keep_until_case_closed boolean not null default false, created_at timestamptz not null default now());

create table cases(
  id uuid primary key default gen_random_uuid(), case_number text not null unique, title text not null,
  description text, classification classification_level not null default 'CONFIDENTIAL',
  status case_status not null default 'UNDER_INVESTIGATION',
  lead_officer_id uuid not null references users, created_by uuid not null references users,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
  closed_at timestamptz);

create table case_members(
  case_id uuid not null references cases, user_id uuid not null references users,
  access access_level not null, added_by uuid not null references users,
  added_at timestamptz not null default now(), primary key(case_id,user_id));

create function doc_search(title text, tags text[], body text) returns tsvector
language sql immutable set search_path = public, pg_catalog as $$
  select setweight(to_tsvector('english'::regconfig, coalesce(title,'')),'A')
      || setweight(to_tsvector('english'::regconfig, coalesce(array_to_string(tags,' '),'')),'B')
      || setweight(to_tsvector('english'::regconfig, left(coalesce(body,''),500000)),'C') $$;

create table documents(
  id uuid primary key default gen_random_uuid(), case_id uuid not null references cases,
  doc_type document_type not null, title text not null,
  classification classification_level not null default 'CONFIDENTIAL',
  tags text[] not null default '{}', extracted_text text,
  approval_status approval_status not null default 'NOT_REQUESTED',
  retention_policy_id uuid references retention_policies, current_version_id uuid,
  created_by uuid not null references users,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
  search_vector tsvector generated always as (doc_search(title,tags,extracted_text)) stored);

create table document_versions(
  id uuid primary key default gen_random_uuid(), document_id uuid not null references documents,
  version_no int not null check (version_no > 0), storage_path text not null unique,
  file_name text not null, mime_type text not null, size_bytes bigint not null check (size_bytes >= 0),
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'), signature text,
  signed_by uuid references users, signed_at timestamptz,
  uploaded_by uuid not null references users, uploaded_at timestamptz not null default now(),
  unique(document_id,version_no), unique(document_id,id));
-- The current version must belong to the same document.
alter table documents add foreign key (id,current_version_id) references document_versions(document_id,id);

create table document_shares(
  id uuid primary key default gen_random_uuid(), document_id uuid not null references documents,
  shared_with uuid not null references users, shared_by uuid not null references users,
  access access_level not null check (access in ('VIEW','COMMENT')),
  expires_at timestamptz, revoked_at timestamptz, created_at timestamptz not null default now());

create table document_comments(
  id uuid primary key default gen_random_uuid(), document_id uuid not null references documents,
  user_id uuid not null references users, body text not null, created_at timestamptz not null default now());

create table approvals(
  id uuid primary key default gen_random_uuid(), document_id uuid not null references documents,
  version_id uuid not null, requested_by uuid not null references users,
  reviewer_id uuid references users, status approval_status not null default 'PENDING'
    check (status <> 'NOT_REQUESTED'),
  comment text, requested_at timestamptz not null default now(), decided_at timestamptz,
  foreign key (document_id,version_id) references document_versions(document_id,id),
  check (status <> 'REJECTED' or length(trim(coalesce(comment,''))) > 0));

create table legal_holds(
  id uuid primary key default gen_random_uuid(), document_id uuid not null references documents,
  reason text not null, placed_by uuid not null references users,
  placed_at timestamptz not null default now(), released_by uuid references users, released_at timestamptz);
create unique index one_active_hold on legal_holds(document_id) where released_at is null;

create table notifications(
  id uuid primary key default gen_random_uuid(), user_id uuid not null references users,
  type text not null, message text not null, document_id uuid references documents,
  read_at timestamptz, created_at timestamptz not null default now());

create table password_reset_tokens(
  id uuid primary key default gen_random_uuid(), user_id uuid not null references users,
  token_hash text not null unique, expires_at timestamptz not null, used_at timestamptz,
  created_at timestamptz not null default now());

create sequence audit_log_seq;
create table audit_log(
  id bigint primary key, occurred_at timestamptz not null, user_id uuid, user_email text,
  action text not null, entity_type text, entity_id uuid, case_id uuid,
  details jsonb not null default '{}', ip_address inet, prev_hash text not null, row_hash text not null);

create function audit_row_hash(a audit_log) returns text
language sql stable set search_path = public, pg_catalog as $$
  select encode(sha256(convert_to(jsonb_build_array(a.prev_hash,a.id,extract(epoch from a.occurred_at),
    a.user_id,a.user_email,a.action,a.entity_type,a.entity_id,a.case_id,a.details,host(a.ip_address))::text,
    'UTF8')),'hex') $$;

create function audit_chain() returns trigger
language plpgsql set search_path = public, pg_catalog as $$
begin
  perform pg_advisory_xact_lock(727001);
  new.id := nextval('audit_log_seq');
  new.occurred_at := clock_timestamp();
  new.prev_hash := coalesce((select row_hash from audit_log order by id desc limit 1),'');
  new.row_hash := audit_row_hash(new);
  return new;
end $$;

create function verify_audit_chain() returns table(is_valid boolean, first_broken_id bigint)
language sql stable set search_path = public, pg_catalog as $$
  with x as (select a.id, a.prev_hash, a.row_hash, audit_row_hash(a) as calc,
      lag(a.row_hash,1,'') over (order by a.id) as expected from audit_log a),
  bad as (select min(id) as id from x where prev_hash <> expected or row_hash <> calc)
  select id is null, id from bad $$;

create function deny_change() returns trigger language plpgsql as $$
begin raise exception '% is protected: % is not allowed', tg_table_name, tg_op; end $$;

create function protect_version() returns trigger language plpgsql as $$
begin
  if (to_jsonb(new) - array['signature','signed_by','signed_at'])
     is distinct from (to_jsonb(old) - array['signature','signed_by','signed_at']) then
    raise exception 'document version content is immutable';
  end if;
  return new;
end $$;

create function touch_updated_at() returns trigger language plpgsql as $$
begin new.updated_at := now(); return new; end $$;

create trigger audit_fill before insert on audit_log for each row execute function audit_chain();
create trigger audit_locked before update or delete or truncate on audit_log execute function deny_change();
create trigger version_update before update on document_versions for each row execute function protect_version();
create trigger version_locked before delete or truncate on document_versions execute function deny_change();
create trigger touch before update on users for each row execute function touch_updated_at();
create trigger touch before update on cases for each row execute function touch_updated_at();
create trigger touch before update on documents for each row execute function touch_updated_at();

create index on cases(lead_officer_id);
create index on case_members(user_id);
create index on documents(case_id);
create index on documents using gin(search_vector);
create index on document_shares(shared_with);
create index on document_comments(document_id);
create index on approvals(status);
create index on notifications(user_id, read_at);
create index on password_reset_tokens(user_id);
create index on audit_log(case_id);
create index on audit_log(user_id, action);

-- Row-level security on, no policies: the publishable key can read nothing.
do $$ declare t text; begin
  foreach t in array array['departments','users','retention_policies','cases','case_members','documents',
    'document_versions','document_shares','document_comments','approvals','legal_holds','notifications',
    'password_reset_tokens','audit_log'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
  end loop;
end $$;

-- Private bucket for encrypted files only. No storage policies: only the secret key can use it.
-- Your plan's global upload limit must also allow this size.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values ('documents','documents',false,57671680,array['application/octet-stream'])
on conflict (id) do update set public=false, file_size_limit=excluded.file_size_limit,
  allowed_mime_types=excluded.allowed_mime_types;

revoke execute on function verify_audit_chain(), audit_row_hash(audit_log) from public, anon, authenticated;

commit;
