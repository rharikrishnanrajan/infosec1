create table cases(id uuid primary key default gen_random_uuid(), case_number text unique not null, title text not null);
create table case_members(case_id uuid references cases, user_id uuid references auth.users,
  role text not null check(role in('viewer','editor')), primary key(case_id,user_id));
create table documents(id uuid primary key default gen_random_uuid(), case_id uuid not null references cases,
  title text not null, doc_type text not null, created_at timestamptz default now());
create table document_versions(document_id uuid references documents, version_no int, filename text not null,
  storage_path text unique not null, sha256 text not null, size bigint not null, uploaded_by uuid not null,
  uploaded_at timestamptz default now(), primary key(document_id,version_no));
create sequence audit_seq;
create table audit_log(id bigint primary key, at timestamptz, user_id uuid not null, action text not null,
  document_id uuid, detail text not null default '', prev_hash text, hash text);

create function audit_digest(a audit_log) returns text language sql stable as $$
  select encode(sha256(convert_to(jsonb_build_array(a.prev_hash,a.id,extract(epoch from a.at),
    a.user_id,a.action,a.document_id,a.detail)::text,'UTF8')),'hex') $$;
create function audit_chain() returns trigger language plpgsql as $$
begin
  perform pg_advisory_xact_lock(4242);
  new.id := nextval('audit_seq'); new.at := clock_timestamp();
  new.prev_hash := coalesce((select hash from audit_log order by id desc limit 1),'');
  new.hash := audit_digest(new);
  return new;
end $$;
create trigger chain before insert on audit_log for each row execute function audit_chain();

create function deny_change() returns trigger language plpgsql as $$
begin raise exception 'records are append-only'; end $$;
create trigger ro before update or delete or truncate on audit_log execute function deny_change();
create trigger ro before update or delete or truncate on document_versions execute function deny_change();

-- No policies: browser API keys get nothing. Only the Rust backend reads these.
alter table cases enable row level security;
alter table case_members enable row level security;
alter table documents enable row level security;
alter table document_versions enable row level security;
alter table audit_log enable row level security;
insert into storage.buckets(id,name,public) values('evidence','evidence',false);
