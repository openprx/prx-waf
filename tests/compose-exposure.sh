#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Static check of the shipped compose files for the exposure defects fixed in
# the compose-defaults batch. No container runtime is needed; the files are
# parsed as YAML (ruby + Psych, preinstalled on macOS and on GitHub's ubuntu
# runners) and checked structurally. Anything the checker does not understand
# is a failure, never a pass.
#
# Violation classes (each is printed as "[class] file: message"):
#   parse           the file is not valid YAML, has duplicate keys, or uses a
#                   shape the checker does not understand
#   pg-publish      a Postgres service publishes a port (outside the loopback
#                   test file)
#   admin-publish   the admin port (container 9527) is published on a
#                   non-loopback address, or on an address that cannot be
#                   resolved statically
#   secret-literal  a secret-like environment variable holds a literal value
#   secret-default  a required secret has a default instead of ${VAR:?}
#   db-url          a DATABASE_URL whose user is not prx_waf_app
#   ca-key          the CA key (or another node's key) can reach a worker:
#                   shared or scratch volumes, unexpected bind mounts, install
#                   lines of the init container, a shared join token
#   caps            NET_ADMIN or any capability outside the allow-list, a
#                   service without cap_drop ALL / no-new-privileges,
#                   privileged, host network or pid
#
# Usage:
#   tests/compose-exposure.sh [file ...]   check the given files (default: the
#                                          shipped docker-compose*.yml files and
#                                          the build overlay merged onto
#                                          docker-compose.yml)
#   tests/compose-exposure.sh --self-test  run tests/fixtures/compose-exposure:
#                                          every fail-* fixture must fail with
#                                          its own class, every pass-* must pass
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v ruby >/dev/null 2>&1 || ! ruby -ryaml -e 'exit 0' >/dev/null 2>&1; then
    echo "ERROR: compose-exposure.sh needs ruby with the yaml library (psych); install ruby and re-run." >&2
    exit 2
fi

ruby - "$@" <<'RUBY'
require 'yaml'

LOOPBACK = ['127.0.0.1', '::1', 'localhost', '[::1]'].freeze
ADMIN_TARGET = '9527'.freeze
POSTGRES_TARGET = '5432'.freeze
CAP_ALLOW = %w[NET_BIND_SERVICE CHOWN DAC_OVERRIDE FOWNER SETGID SETUID].freeze
BIND_ALLOW = %w[./configs ./rules ./data ./web/admin-ui/dist ./deploy/postgres-init].freeze
REQUIRED_SECRETS = %w[JWT_SECRET MASTER_KEY POSTGRES_PASSWORD PRXWAF_DB_PASSWORD].freeze
EMPTY_DEFAULT_OK = %w[ADMIN_PASSWORD PRXWAF_CLUSTER_CA_PASSPHRASE].freeze
SECRET_NAME = /(PASSWORD|SECRET|TOKEN|PASSPHRASE|(\A|_)KEY\z|MASTER_KEY)/

class Report
  attr_reader :items
  def initialize(file)
    @file = file
    @items = []
  end

  def add(klass, msg)
    @items << [klass, "#{@file}: #{msg}"]
  end
end

# Duplicate mapping keys are accepted by Psych (the last wins) and hide the
# first definition from a reader; refuse them.
def duplicate_keys(node, path, found)
  if node.is_a?(Psych::Nodes::Mapping)
    seen = {}
    node.children.each_slice(2) do |k, v|
      next unless k.is_a?(Psych::Nodes::Scalar)
      found << "#{path}/#{k.value}" if seen[k.value]
      seen[k.value] = true
      duplicate_keys(v, "#{path}/#{k.value}", found)
    end
  elsif node.respond_to?(:children) && node.children
    node.children.each { |c| duplicate_keys(c, path, found) }
  end
end

def load_compose(path, rep)
  text = File.read(path)
  stream = Psych.parse_stream(text)
  dups = []
  stream.children.each { |doc| duplicate_keys(doc.root, '', dups) if doc.root }
  dups.each { |d| rep.add('parse', "duplicate key #{d}") }
  data = YAML.load(text)
  unless data.is_a?(Hash)
    rep.add('parse', 'top level is not a mapping')
    return nil
  end
  data
rescue StandardError, Psych::Exception => e
  rep.add('parse', "cannot parse: #{e.class}: #{e.message.lines.first.to_s.strip}")
  nil
end

# Replace ${VAR:-default} by its default; leave anything else as is.
def resolve_default(str)
  str.gsub(/\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}/) { Regexp.last_match(1) }
end

def parse_port(entry, rep, svc)
  case entry
  when Integer
    return { ip: nil, published: nil, target: entry.to_s, short: true }
  when String
    s = resolve_default(entry.strip)
    s = s.sub(%r{/[A-Za-z]+\z}, '') # protocol suffix
    if s =~ /\A\[([0-9a-fA-F:]+)\]:(.+)\z/
      ip = "[#{Regexp.last_match(1)}]"
      rest = Regexp.last_match(2).split(':', -1)
      return nil unless rest.size == 2
      return { ip: ip, published: rest[0], target: rest[1] }
    end
    parts = s.split(':', -1)
    case parts.size
    when 1 then return { ip: nil, published: nil, target: parts[0] }
    when 2 then return { ip: nil, published: parts[0], target: parts[1] }
    when 3 then return { ip: parts[0], published: parts[1], target: parts[2] }
    end
    nil
  when Hash
    known = %w[target published host_ip protocol mode name app_protocol]
    unknown = entry.keys.map(&:to_s) - known
    unless unknown.empty?
      rep.add('parse', "service #{svc}: unknown port keys #{unknown.inspect}")
      return :bad
    end
    ip = entry['host_ip']
    ip = resolve_default(ip.to_s) unless ip.nil?
    { ip: ip, published: entry['published'].to_s, target: entry['target'].to_s }
  end
end

def normalise_env(env, rep, svc)
  case env
  when nil then {}
  when Hash then env.each_with_object({}) { |(k, v), h| h[k.to_s] = v.nil? ? nil : v.to_s }
  when Array
    env.each_with_object({}) do |item, h|
      unless item.is_a?(String)
        rep.add('parse', "service #{svc}: environment list entry is not a string")
        next
      end
      k, v = item.split('=', 2)
      h[k] = v
    end
  else
    rep.add('parse', "service #{svc}: environment has an unsupported shape")
    {}
  end
end

def as_list(value, rep, svc, key)
  case value
  when nil then []
  when Array then value.map(&:to_s)
  else
    rep.add('parse', "service #{svc}: #{key} is not a list")
    []
  end
end

def check_service(name, svc, rep, ctx)
  unless svc.is_a?(Hash)
    rep.add('parse', "service #{name} is not a mapping")
    return
  end
  is_postgres = name =~ /postgres/ || svc['image'].to_s =~ /postgres/
  is_test = ctx[:test]

  # ports
  ports = svc['ports']
  unless ports.nil? || ports.is_a?(Array)
    rep.add('parse', "service #{name}: ports is not a list")
    ports = []
  end
  (ports || []).each do |entry|
    p = parse_port(entry, rep, name)
    if p == :bad
      next
    elsif p.nil?
      rep.add('parse', "service #{name}: port entry #{entry.inspect} not understood")
      next
    end
    loop_ok = !p[:ip].nil? && LOOPBACK.include?(p[:ip])
    if is_postgres || p[:target] == POSTGRES_TARGET
      rep.add('pg-publish', "service #{name} publishes #{entry.inspect}") unless is_test && is_postgres && loop_ok
    end
    if p[:target] == ADMIN_TARGET || p[:target] =~ /[^0-9]/
      rep.add('admin-publish', "service #{name} publishes #{entry.inspect} on a non-loopback or unresolved address") unless loop_ok
    end
    if p[:target] =~ /\A[0-9]+\z/ && p[:published] && p[:published] =~ /[^0-9]/ && p[:published] != ''
      rep.add('parse', "service #{name}: published port #{p[:published].inspect} not understood")
    end
  end

  # environment
  env = normalise_env(svc['environment'], rep, name)
  env.each do |k, v|
    next unless k =~ SECRET_NAME || REQUIRED_SECRETS.include?(k)
    if v.nil? || v.empty?
      rep.add('secret-literal', "service #{name}: #{k} is passed through unset") if REQUIRED_SECRETS.include?(k) && !is_test
      next
    end
    unless v.include?('${')
      rep.add('secret-literal', "service #{name}: #{k} holds a literal value")
      next
    end
    if REQUIRED_SECRETS.include?(k)
      required = v =~ /\A\$\{[A-Za-z_][A-Za-z0-9_]*:\?[^}]*\}\z/
      test_ok = is_test && %w[POSTGRES_PASSWORD PRXWAF_DB_PASSWORD].include?(k) && v =~ /\A\$\{[A-Za-z_]+:-[^}]*\}\z/
      rep.add('secret-default', "service #{name}: #{k} must be ${VAR:?...}, found #{v}") unless required || test_ok
    elsif v =~ /\$\{[A-Za-z_]+:-[^}]+\}/ && !(v =~ /\A\$\{[A-Za-z_]+:-\}\z/)
      rep.add('secret-default', "service #{name}: #{k} has a non-empty default (#{v})")
    end
  end
  if env.key?('DATABASE_URL')
    v = env['DATABASE_URL'].to_s
    unless v =~ %r{\Apostgres(ql)?://prx_waf_app(:|@)}
      rep.add('db-url', "service #{name}: DATABASE_URL user is not prx_waf_app")
    end
  end
  # a URL given in a list entry or as a pass-through is covered above (nil value)
  rep.add('db-url', "service #{name}: DATABASE_URL passed through from the environment") if env.key?('DATABASE_URL') && env['DATABASE_URL'].nil?

  # capabilities and privileges
  rep.add('caps', "service #{name} is privileged") if svc['privileged'] == true || svc['privileged'].to_s == 'true'
  %w[network_mode pid ipc].each do |k|
    rep.add('caps', "service #{name}: #{k}: #{svc[k]}") if svc[k].to_s =~ /\Ahost\z/
  end
  adds = as_list(svc['cap_add'], rep, name, 'cap_add').map { |c| c.sub(/\ACAP_/, '').upcase }
  drops = as_list(svc['cap_drop'], rep, name, 'cap_drop').map { |c| c.sub(/\ACAP_/, '').upcase }
  (adds - CAP_ALLOW).each { |c| rep.add('caps', "service #{name} adds capability #{c}") }
  unless ctx[:overlay]
    rep.add('caps', "service #{name} does not cap_drop ALL") unless drops.include?('ALL')
    unless as_list(svc['security_opt'], rep, name, 'security_opt').any? { |o| o =~ /\Ano-new-privileges(:|=)true\z/ }
      rep.add('caps', "service #{name} lacks no-new-privileges:true")
    end
  end
  rep.add('parse', "service #{name}: volumes_from is not understood") if svc.key?('volumes_from')
end

def mounts(svc, rep, name)
  list = svc['volumes']
  return [] if list.nil?
  unless list.is_a?(Array)
    rep.add('parse', "service #{name}: volumes is not a list")
    return []
  end
  list.map do |m|
    case m
    when String
      src, dst = m.split(':', 3)
      { src: src, dst: dst, bind: src =~ %r{\A(\.|/|~)} ? true : false }
    when Hash
      if m['type'].to_s == 'bind'
        { src: m['source'].to_s, dst: m['target'].to_s, bind: true }
      elsif m['type'].to_s == 'tmpfs'
        { src: nil, dst: m['target'].to_s, bind: false, tmpfs: true }
      else
        { src: m['source'].to_s, dst: m['target'].to_s, bind: false }
      end
    else
      rep.add('parse', "service #{name}: volume entry #{m.inspect} not understood")
      nil
    end
  end.compact
end

# Parse the `install` commands of the init container's script.
def install_lines(cmd)
  text = cmd.is_a?(Array) ? cmd.join("\n") : cmd.to_s
  text = text.gsub(/\\\n/, ' ')
  text.lines.map(&:strip).select { |l| l =~ /\Ainstall(\s|\z)/ }
end

def check_cluster(services, rep)
  init = services['cluster-init']
  workers = services.keys.select { |n| n =~ /\Anode-[b-z]\z/ }
  main = services['node-a']
  return if workers.empty? && main.nil?
  if init.nil? || main.nil?
    rep.add('ca-key', 'cluster layout has nodes but no cluster-init / node-a service: CA key placement cannot be determined')
    return
  end

  mnt = {}
  services.each { |n, s| mnt[n] = s.is_a?(Hash) ? mounts(s, rep, n) : [] }
  node_names = services.keys.select { |n| n =~ /\Anode-[a-z]\z/ }
  named = lambda { |n| mnt[n].reject { |m| m[:bind] || m[:tmpfs] }.map { |m| m[:src] } }
  node_vols = node_names.flat_map { |n| named.call(n) }.uniq
  init_vols = mnt['cluster-init'].reject { |m| m[:bind] || m[:tmpfs] }
  scratch = init_vols.map { |m| m[:src] }.uniq - node_vols
  rep.add('ca-key', 'cluster-init has no private scratch volume') if scratch.empty?

  # destination path -> volume, for the init container
  dest_volume = lambda do |dest|
    best = init_vols.select { |m| m[:dst] && (dest == m[:dst] || dest.start_with?(m[:dst].chomp('/') + '/')) }
                    .max_by { |m| m[:dst].length }
    best && best[:src]
  end
  owners = lambda { |vol| node_names.select { |n| named.call(n).include?(vol) } }

  installs = install_lines(init['command'])
  rep.add('ca-key', 'cluster-init installs nothing (cannot verify per-node key separation)') if installs.empty?
  installs.each do |line|
    toks = line.split(/\s+/)
    toks.shift
    mode = nil
    args = []
    i = 0
    while i < toks.size
      t = toks[i]
      if t == '-m'
        mode = toks[i + 1]
        i += 2
      elsif t =~ /\A--mode=(.+)\z/
        mode = Regexp.last_match(1)
        i += 1
      elsif t =~ /\A-m(.+)\z/
        mode = Regexp.last_match(1)
        i += 1
      elsif t.start_with?('-')
        rep.add('ca-key', "cluster-init: install option #{t} not understood")
        i += 1
      else
        args << t
        i += 1
      end
    end
    unless mode == '0600'
      rep.add('ca-key', "cluster-init: install line must use -m 0600: #{line}")
    end
    if args.size < 2
      rep.add('ca-key', "cluster-init: install line not understood: #{line}")
      next
    end
    dest = args.pop
    vol = dest_volume.call(dest)
    sources = args
    sources.each do |src|
      if src =~ /[*?\[\$`]/
        rep.add('ca-key', "cluster-init: install source #{src} is not a literal path (cannot verify)")
        next
      end
      base = File.basename(src)
      next unless base =~ /\.key\z/
      if vol.nil?
        rep.add('ca-key', "cluster-init: #{base} installed to #{dest}, which is not a mounted volume")
        next
      end
      own = owners.call(vol)
      if base == 'cluster-ca.key'
        rep.add('ca-key', "cluster-init installs cluster-ca.key into #{vol}, mounted by #{own.inspect} (only node-a may hold it)") unless own == ['node-a']
      elsif base =~ /\A(node-[a-z])\.key\z/
        want = Regexp.last_match(1)
        rep.add('ca-key', "cluster-init installs #{base} into #{vol}, mounted by #{own.inspect} (only #{want})") unless own == [want]
      else
        rep.add('ca-key', "cluster-init installs unexpected key file #{base}")
      end
    end
  end

  workers.each do |w|
    mnt[w].each do |m|
      if m[:bind]
        rep.add('ca-key', "worker #{w} bind-mounts #{m[:src]} (not in the allow-list)") unless BIND_ALLOW.include?(m[:src].to_s.chomp('/'))
      elsif m[:tmpfs]
        next
      else
        v = m[:src]
        rep.add('ca-key', "worker #{w} mounts the init scratch volume #{v}") if scratch.include?(v)
        others = owners.call(v) - [w]
        rep.add('ca-key', "worker #{w} mounts volume #{v}, also mounted by #{others.inspect}") unless others.empty?
      end
    end
    # join token: one per worker
    tok = normalise_env(services[w]['environment'], rep, w)['PRXWAF_CLUSTER_JOIN_TOKEN'].to_s
    letter = w.sub('node-', '').upcase
    unless tok =~ /PRXWAF_CLUSTER_JOIN_TOKEN_#{letter}\b/
      rep.add('ca-key', "worker #{w} does not take its own join token (PRXWAF_CLUSTER_JOIN_TOKEN_#{letter}): #{tok.inspect}")
    end
    %w[PRXWAF_CLUSTER_CA_PASSPHRASE PRXWAF_CLUSTER_REPLICATE_CA_KEY].each do |k|
      if normalise_env(services[w]['environment'], rep, w).key?(k)
        rep.add('ca-key', "worker #{w} receives #{k}")
      end
    end
  end
  # the init container must not sit on a network
  nm = init['network_mode'].to_s
  rep.add('ca-key', 'cluster-init is on a network while it holds the CA key') unless nm == 'none'
end

def check_data(data, file, rep, ctx)
  extra = data.keys.map(&:to_s) - %w[version name services volumes networks]
  extra.each { |k| rep.add('parse', "unknown top-level key #{k}") }
  services = data['services']
  unless services.is_a?(Hash)
    rep.add('parse', 'no services mapping')
    return
  end
  services.each { |n, s| check_service(n.to_s, s, rep, ctx) }
  check_cluster(services.each_with_object({}) { |(k, v), h| h[k.to_s] = v }, rep) unless ctx[:overlay]
end

def check_file(path, data_override = nil, label = nil)
  rep = Report.new(label || path)
  base = File.basename(path)
  ctx = { test: base == 'docker-compose.test.yml', overlay: base == 'docker-compose.build.yml' }
  data = data_override || load_compose(path, rep)
  check_data(data, path, rep, ctx) if data
  rep.items
end

def merged_build_check
  rep = Report.new('docker-compose.yml + docker-compose.build.yml')
  a = load_compose('docker-compose.yml', rep)
  b = load_compose('docker-compose.build.yml', rep)
  if a && b && a['services'].is_a?(Hash) && b['services'].is_a?(Hash)
    merged = a.dup
    merged['services'] = a['services'].dup
    b['services'].each do |n, s|
      merged['services'][n] = (merged['services'][n] || {}).merge(s)
    end
    check_data(merged, 'merged', rep, { test: false, overlay: false })
  end
  rep.items
end

args = ARGV.dup
if args == ['--self-test']
  dir = 'tests/fixtures/compose-exposure'
  fixtures = Dir.glob("#{dir}/*.yml").sort
  if fixtures.empty?
    warn "no fixtures in #{dir}"
    exit 1
  end
  bad = 0
  fixtures.each do |f|
    name = File.basename(f)
    items = check_file(f)
    if name.start_with?('pass-')
      if items.empty?
        puts "ok   #{name}"
      else
        bad += 1
        puts "FAIL #{name}: expected to pass, got:"
        items.each { |k, m| puts "       [#{k}] #{m}" }
      end
    elsif (klass = %w[parse pg-publish admin-publish secret-literal secret-default db-url ca-key caps].find { |c| name.start_with?("fail-#{c}-") })
      if items.any? { |k, _| k == klass }
        puts "ok   #{name} (flagged [#{klass}])"
      else
        bad += 1
        puts "FAIL #{name}: expected a [#{klass}] violation, got #{items.map(&:first).uniq.inspect}"
      end
    else
      bad += 1
      puts "FAIL #{name}: fixture name must be pass-*.yml or fail-<class>-*.yml"
    end
  end
  puts bad.zero? ? "self-test: #{fixtures.size} fixtures behave as expected" : "self-test: #{bad} fixture(s) misbehave"
  exit(bad.zero? ? 0 : 1)
end

targets = if args.empty?
  %w[docker-compose.yml docker-compose.firedrill.yml docker-compose.cluster.yml docker-compose.test.yml docker-compose.build.yml]
else
  args
end

failed = 0
targets.each do |f|
  unless File.file?(f)
    puts "FAIL #{f}: missing"
    failed += 1
    next
  end
  items = check_file(f)
  if items.empty?
    puts "PASS #{f}"
  else
    failed += 1
    puts "FAIL #{f}"
    items.each { |k, m| puts "    [#{k}] #{m}" }
  end
end
if args.empty?
  items = merged_build_check
  if items.empty?
    puts 'PASS docker-compose.yml + docker-compose.build.yml (merged)'
  else
    failed += 1
    puts 'FAIL docker-compose.yml + docker-compose.build.yml (merged)'
    items.each { |k, m| puts "    [#{k}] #{m}" }
  end
end
exit(failed.zero? ? 0 : 1)
RUBY
