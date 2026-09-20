-- Bhavishya Mart India — Supabase schema
-- Run in Supabase → SQL Editor. Users are created ONLY by admin (server route, service-role key).

create type user_role as enum ('admin','user');
create type share_status as enum ('clicked','verified','rejected');
create type order_status as enum ('pending','paid','processing','shipped','delivered','cancelled');
create type payment_status as enum ('created','paid','failed','refunded');

-- One row per login. auth.users holds the password; username login = username@<your-domain> internally.
create table profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null,
  full_name text,
  mobile text,
  email text,                                   -- needed for the forgot-password email link
  role user_role not null default 'user',
  is_active boolean not null default true,
  must_change_password boolean not null default true,
  created_by uuid references profiles(id),
  created_at timestamptz not null default now()
);

create table posts (                            -- admin's posts that users share on Facebook
  id uuid primary key default gen_random_uuid(),
  title text,
  caption text not null,
  image_url text,
  link_url text,
  is_published boolean not null default true,
  created_by uuid references profiles(id),
  created_at timestamptz not null default now()
);

create table shares (                           -- user clicked/confirmed sharing a post
  id uuid primary key default gen_random_uuid(),
  post_id uuid not null references posts(id) on delete cascade,
  user_id uuid not null references profiles(id) on delete cascade,
  status share_status not null default 'clicked',
  proof_url text,                               -- optional: Facebook post link/screenshot for admin to verify
  created_at timestamptz not null default now(),
  unique (post_id, user_id)
);

create table notifications (                    -- admin bell
  id uuid primary key default gen_random_uuid(),
  type text not null,                           -- 'share' | 'order'
  message text not null,
  ref_id uuid,
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);

create table products (
  id uuid primary key default gen_random_uuid(),
  code text unique not null,
  name text not null,
  category text not null,
  fabric text, gsm int,
  sizes text[] not null default '{}',
  colors text[] not null default '{}',
  moq int not null default 1,
  price numeric(10,2) not null,
  status text not null default 'available',
  images text[] not null default '{}',
  description text,
  created_at timestamptz not null default now()
);

create table orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles(id),
  status order_status not null default 'pending',
  total numeric(10,2) not null,
  address text not null,
  mobile text not null,
  created_at timestamptz not null default now()
);
create table order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references orders(id) on delete cascade,
  product_id uuid not null references products(id),
  size text, color text,
  qty int not null check (qty > 0),
  unit_price numeric(10,2) not null
);
create table payments (                         -- written only by server (Razorpay order + webhook)
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references orders(id),
  user_id uuid not null references profiles(id),
  gateway_order_id text,
  gateway_payment_id text,
  method text,                                  -- upi | card | netbanking
  amount numeric(10,2) not null,
  status payment_status not null default 'created',
  created_at timestamptz not null default now()
);

-- Helpers & notification triggers
create function is_admin() returns boolean language sql stable security definer set search_path = public as
$$ select exists (select 1 from profiles where id = auth.uid() and role = 'admin') $$;

create function notify_share() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into notifications (type, message, ref_id)
  select 'share', p.username || ' shared a post', new.id from profiles p where p.id = new.user_id;
  return new;
end $$;
create trigger on_share after insert on shares for each row execute function notify_share();

create function notify_order() returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into notifications (type, message, ref_id)
  select 'order', 'New order from ' || p.username || ' (₹' || new.total || ')', new.id from profiles p where p.id = new.user_id;
  return new;
end $$;
create trigger on_order after insert on orders for each row execute function notify_order();

-- Row Level Security: users see only their own data; admin sees everything
alter table profiles enable row level security;
alter table posts enable row level security;
alter table shares enable row level security;
alter table notifications enable row level security;
alter table products enable row level security;
alter table orders enable row level security;
alter table order_items enable row level security;
alter table payments enable row level security;

create policy admin_all_profiles on profiles for all using (is_admin());
create policy own_profile on profiles for select using (id = auth.uid());     -- no user UPDATE: prevents role tampering
create policy admin_all_posts on posts for all using (is_admin());
create policy read_posts on posts for select to authenticated using (is_published);
create policy admin_all_shares on shares for all using (is_admin());
create policy own_shares_read on shares for select using (user_id = auth.uid());
create policy own_shares_add on shares for insert with check (user_id = auth.uid() and status = 'clicked');
create policy admin_all_notifications on notifications for all using (is_admin());
create policy admin_all_products on products for all using (is_admin());
create policy read_products on products for select to authenticated using (true);
create policy admin_all_orders on orders for all using (is_admin());
create policy own_orders_read on orders for select using (user_id = auth.uid());
create policy own_orders_add on orders for insert with check (user_id = auth.uid() and status = 'pending');
create policy admin_all_items on order_items for all using (is_admin());
create policy own_items on order_items for select using (exists (select 1 from orders o where o.id = order_id and o.user_id = auth.uid()));
create policy own_items_add on order_items for insert with check (exists (select 1 from orders o where o.id = order_id and o.user_id = auth.uid()));
create policy admin_read_payments on payments for select using (is_admin());
create policy own_payments on payments for select using (user_id = auth.uid());
