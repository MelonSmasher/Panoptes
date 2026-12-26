#!/usr/bin/env bash
# Writes what a first installation needs: the settings in .env, and in secrets/ passwords, a
# private certificate authority, and certificates from it for the web UI, for NATS and for the
# enrollment endpoint. It's safe to run again: it keeps what's there and adds what's missing.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

usage() {
	cat <<'EOF'
usage: setup.sh --address <management address> [--name <DNS name>]... [--search | --no-search]
                [--vulnerabilities] [--backups <directory> | --no-backups] [--worker]
                [--[no-]screenshots] [--[no-]vnc-pictures] [--[no-]camera-pictures]
                [--camera-decoder] [--dir <directory>]

  --address  The address of this host that services listen on, IPv4 or IPv6. Required the
             first time. Eyes and browsers on the management network use it.
  --name     A DNS name that eyes and browsers will use for this host. It goes into the
             certificates.
  --no-search  Leave OpenSearch out, which needs 2 GB of memory. Without it, the web UI can't
             search. docs/operations.md says what else to do, both ways.
  --search   Turn it on later.
  --vulnerabilities  Fetch data about known vulnerabilities from the NVD, CISA and FIRST, and keep it
             up to date. That takes up to 2 GB in the database.
  --backups  Where the backup of every night goes. Default: backups/, next to this script. A new
             installation makes them, unless something else on this host does already.
  --no-backups  Make none by itself.
  --worker   Run a worker here too. It has to enroll first: the web UI has the commands for both.
  --screenshots  Have the worker here take pictures of the devices' web pages.
  --vnc-pictures, --camera-pictures  Let administrators allow pictures of screens and cameras in
             the web UI.
  --camera-decoder  Build what pictures of cameras with H.264 or H.265 take, and turn it on.
  --dir      Where .env and secrets/ go. Default: next to this script.

Running it again with another address or name changes the settings and reissues the
certificates. Then run: docker compose up -d --force-recreate
EOF
}

address="" names=() search="" vulnerabilities=false worker=false backups="" arguments=("$@")
screenshots="" vnc="" cameras="" decoder=false
while (($#)); do
	case $1 in
	--address | --name | --dir | --backups)
		[[ -n ${2:-} ]] || die "$1 needs a value"
		case $1 in
		--backups) backups=$2 ;;
		--address) address=${2,,} ;;
		--name) names+=("${2,,}") ;;
		--dir) dir=$2 ;;
		esac
		shift 2
		;;
	--search | --no-search)
		search=on
		[[ $1 == --search ]] || search=off
		shift
		;;
	--vulnerabilities)
		vulnerabilities=true
		shift
		;;
	--worker)
		worker=true
		shift
		;;
	--no-backups) backups=none && shift ;;
	--screenshots) screenshots=on && shift ;;
	--no-screenshots) screenshots=off && shift ;;
	--vnc-pictures) vnc=1 && shift ;;
	--no-vnc-pictures) vnc=0 && shift ;;
	--camera-pictures) cameras=1 && shift ;;
	--no-camera-pictures) cameras=0 && shift ;;
	--camera-decoder) decoder=true && shift ;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		exit 2
		;;
	esac
done
command -v openssl >/dev/null || die "openssl isn't installed"
mkdir -p -- "$dir"
dir=$(cd -- "$dir" && pwd)
[[ $dir != *[\'\\]* ]] || die "the directory's path can't have a quote or a backslash in it"
env_file=$dir/.env secrets=$dir/secrets

# valid_address ADDRESS: an address of one interface. 0.0.0.0 and :: would publish on every
# interface, the scanned networks included, and there are many ways to write them. So this
# lists what's allowed: for IPv6, that's global, unique local and ::1.
valid_address() {
	local octet
	if [[ $1 == *:* ]]; then
		[[ $1 =~ ^([23][0-9a-f]{3}|f[cd][0-9a-f]{2}):[0-9a-f:]+$ || $1 == ::1 ]]
		return
	fi
	[[ $1 =~ ^([1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
	for octet in ${1//./ }; do
		((octet <= 255)) || return 1
	done
	((${1%%.*} < 224)) # not multicast or broadcast
}

[[ -n $address ]] || address=$(get_env PANOPTES_MGMT_ADDR)
[[ -n $address ]] || {
	usage >&2
	die "--address is required the first time"
}
valid_address "$address" ||
	die "$address isn't an address of one interface. Services must not listen on every interface."
if ((${#names[@]} == 0)); then
	IFS=, read -r -a names <<<"$(get_env PANOPTES_NAMES)"
fi
for name in "${names[@]}"; do
	[[ $name =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die "$name isn't a DNS name"
done

[[ -f $env_file ]] || ! command -v docker >/dev/null || settle "${arguments[@]}"

# Containers run as users of their own, which have no name here, so the files themselves are
# readable. This directory is what keeps everyone else on the host out.
mkdir -p -- "$secrets"
chmod 0700 "$secrets"
mkdir -p -- "$secrets/ca" "$secrets/nats" "$secrets/enrollment" "$secrets/panoptes"
chmod 0755 "$secrets"/*/

work=$(mktemp -d "$secrets/.setup.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

# put FILE: replaces FILE, in one step, with standard input.
put() {
	cat >"$work/put"
	chmod 0444 "$work/put"
	mv -- "$work/put" "$secrets/$1"
}

# pair A B: succeeds if neither exists yet, and fails if both do. One without the other is
# damage that only a person can judge.
pair() {
	[[ -e $secrets/$1 || -e $secrets/$2 ]] || return 0
	[[ -e $secrets/$1 && -e $secrets/$2 ]] ||
		die "only one of $secrets/$1 and $secrets/$2 is there. Restore the other from a backup."
	return 1
}

password() { openssl rand -hex 32; }

if pair postgres_owner_password db_owner_url; then
	owner=$(password)
	printf '%s\n' "$owner" | put postgres_owner_password
	echo "postgres://panoptes_owner:$owner@postgres:5432/panoptes?sslmode=disable" | put db_owner_url
fi
# A login for each process that has its own privileges. The service migrate sets them up.
for login in panoptes:db_url panoptes_enroll:enrollment_db_url panoptes_nats:nats_auth_db_url panoptes_vulndata_app:vulndata_db_url; do
	if [[ ! -e $secrets/${login#*:} ]]; then
		echo "postgres://${login%%:*}:$(password)@postgres:5432/panoptes?sslmode=disable" | put "${login#*:}"
	fi
done

# What encrypts the secrets in the database. If it's lost, they have to be entered again.
if [[ ! -e $secrets/secrets_key ]]; then
	password | put secrets_key
fi
# Only somebody who wants alerts on Matrix has something to put in here.
if [[ ! -e $secrets/matrix_access_token ]]; then
	put matrix_access_token </dev/null
fi
# The same goes for a provider of single sign-on, and for certificates from an authority of one's own.
for optional in oidc_client_secret extra_ca; do
	if [[ ! -e $secrets/$optional ]]; then
		put "$optional" </dev/null
	fi
done
# And for a key for the NVD's API, which is optional.
if [[ ! -e $secrets/nvd_key ]]; then
	put nvd_key </dev/null
fi

# ssl ARGUMENTS: openssl, which only gets to speak when it fails.
ssl() {
	openssl "$@" 2>"$work/log" || {
		cat "$work/log" >&2
		die "openssl $1 failed"
	}
}

# config SERVICE: what the certificates say. A server is known by its service's name to the
# other containers, and by the address and the names given here to everyone else.
config() {
	cat <<EOF
[req]
distinguished_name = subject
prompt = no
[subject]
CN = Panoptes $1
[authority]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = @names
[names]
IP.1 = 127.0.0.1
IP.2 = $address
DNS.1 = $1
DNS.2 = localhost
EOF
	local i
	for i in "${!names[@]}"; do
		echo "DNS.$((i + 3)) = ${names[i]}"
	done
}

days=3650
if pair ca/ca.crt ca/ca.key; then
	config CA >"$work/ca.cnf"
	ssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$days" -sha256 \
		-config "$work/ca.cnf" -extensions authority -keyout "$work/ca.key" -out "$work/ca.crt"
	put ca/ca.key <"$work/ca.key"
	put ca/ca.crt <"$work/ca.crt"
fi

# certified SERVICE: its certificate is from this authority, covers the address and every
# name, and is good for another 30 days.
certified() {
	local check
	[[ -e $secrets/$1/server.crt && -e $secrets/$1/server.key ]] || return 1
	for check in "-verify_ip $address" "${names[@]/#/-verify_hostname }"; do
		# shellcheck disable=SC2086 # an option and its value, neither with spaces
		openssl verify -CAfile "$secrets/ca/ca.crt" -attime "$(($(date +%s) + 30 * 86400))" \
			$check "$secrets/$1/server.crt" >/dev/null 2>&1 || return 1
	done
}

for service in nats enrollment panoptes; do
	certified "$service" && continue
	config "$service" >"$work/server.cnf"
	ssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
		-config "$work/server.cnf" -keyout "$work/server.key" -out "$work/server.csr"
	ssl x509 -req -in "$work/server.csr" -days "$days" -sha256 -set_serial "0x$(openssl rand -hex 16)" \
		-CA "$secrets/ca/ca.crt" -CAkey "$secrets/ca/ca.key" \
		-extfile "$work/server.cnf" -extensions server -out "$work/server.crt"
	put "$service/server.key" <"$work/server.key"
	put "$service/server.crt" <"$work/server.crt"
	echo "issued a certificate for the service $service at $address${names[*]:+ and ${names[*]}}"
done

[[ -n $search || -f $env_file ]] || search=on
if [[ $search == on ]]; then
	profiles=$(get_env COMPOSE_PROFILES)
	[[ ,$profiles, == *,search,* ]] || set_env COMPOSE_PROFILES "search${profiles:+,$profiles}"
	[[ -n $(get_env PANOPTES_OPENSEARCH_URL) ]] || set_env PANOPTES_OPENSEARCH_URL http://opensearch:9200
elif [[ $search == off && -f $env_file ]]; then
	profiles=,$(get_env COMPOSE_PROFILES), && profiles=${profiles//,search,/,}
	profiles=${profiles#,}
	set_env COMPOSE_PROFILES "${profiles%,}"
	set_env PANOPTES_OPENSEARCH_URL ""
fi
if $vulnerabilities; then
	set_env PANOPTES_VULNDATA_FETCH on
fi
! $worker || profile on worker
if [[ $screenshots == on ]]; then
	has_profile worker || die "there's no worker here. On another host, start it with --profile worker --profile screenshots."
	profile on screenshots
elif [[ $screenshots == off ]]; then
	profile off screenshots
fi
[[ -z $vnc ]] || set_env PANOPTES_VNC_PICTURES "$vnc"
[[ -z $cameras ]] || set_env PANOPTES_CAMERA_PICTURES "$cameras"
# These come with the pictures of web pages.
if [[ $vnc == 1 || $cameras == 1 ]] && has_profile worker; then profile on screenshots; fi
# Some systems only let the browser make its sandbox with a profile, which the guard's install.sh loads where it's needed.
if has_profile screenshots; then
	loaded=$([[ ! -e /etc/apparmor.d/panoptes-browser ]] || echo panoptes-browser)
	[[ -n $(get_env PANOPTES_BROWSER_APPARMOR | grep -vx panoptes-browser) || $loaded == "$(get_env PANOPTES_BROWSER_APPARMOR)" ]] || set_env PANOPTES_BROWSER_APPARMOR "$loaded"
fi
if $decoder; then
	build_decoder || die "the decoder couldn't be built"
	if has_profile worker; then
		profile on decoder
	else
		echo "the decoder is built. This takes it to a worker's host: docker save panoptes-decoder | ssh <host> docker load"
	fi
fi
host=$address
[[ $host != *:* ]] || host="[$host]" # as it's written in a URL
set_env PANOPTES_MGMT_HOST "$host"
set_env PANOPTES_MGMT_ADDR "$address"
set_env PANOPTES_NAMES "$(IFS=,; echo "${names[*]}")"

# somebody_else: what makes backups on this host already, if anything does.
somebody_else() {
	if systemctl is-enabled --quiet panoptes-backup.timer 2>/dev/null; then
		echo panoptes-backup.timer
	elif crontab -l 2>/dev/null | grep -v '^[[:space:]]*#' | grep -q 'compose/backup\.sh'; then
		echo "your crontab"
	else
		grep -rlsE '^[^#]*compose/backup\.sh' /etc/crontab /etc/cron.d /etc/cron.daily /etc/systemd/system | head -n 1
	fi
}

had=$(get_env PANOPTES_BACKUP_DIR) usual=$dir/backups
if [[ ${PANOPTES_ROLLBACK:-} == 1 && ! -e $(dirname -- "$COMPOSE_FILE")/backup.yaml ]]; then
	profile off backup # upgrade.sh has gone back to a version that makes none by itself
elif [[ $backups == none ]]; then
	set_env PANOPTES_BACKUP_DIR ""
	profile off backup
elif [[ -n $backups ]]; then
	backups=$(realpath -m -- "$backups")
	[[ $backups != *[\'\\]* ]] || die "the path of the backups can't have a quote or a backslash in it"
	mkdir -p -- "$backups" 2>/dev/null || die "can't make the directory $backups for the backups"
elif [[ -n $had ]]; then
	# After a restore on another host, the usual place is another one, and somebody's own may not be there.
	[[ $had == "$(dirname -- "$(get_env PANOPTES_SECRETS_DIR)")/backups" ]] && backups=$usual || backups=$had
	mkdir -p -- "$backups" 2>/dev/null || {
		echo "note: there's no $backups here, so the backups go to the usual place. --backups names another one."
		backups=$usual
	}
elif ! grep -q '^PANOPTES_BACKUP_DIR=' "$env_file"; then
	other=$(somebody_else) || true
	[[ -z $other ]] || echo "backups are made by $other already, so Panoptes makes none by itself"
	[[ -n $other ]] || backups=$usual
fi
if [[ -n $backups && $backups != none ]]; then
	mkdir -p -- "$backups"
	set_env PANOPTES_BACKUP_DIR "$backups"
	profile on backup
	if [[ -z $(get_env PANOPTES_TIMEZONE) ]]; then
		zone=$(readlink -f /etc/localtime | sed -n 's|^.*/zoneinfo/||p') || true
		set_env PANOPTES_TIMEZONE "${zone:-UTC}"
	fi
	set_env PANOPTES_BACKUP_USER "$(stat -c %u:%g -- "$secrets")"
	at=$(get_env PANOPTES_BACKUP_AT)
	[[ $dir == "$here" ]] && where="" || where=" --dir $dir"
	[[ ${PANOPTES_ROLLBACK:-} == 1 ]] || echo "a backup goes to $backups every night at ${at:-02:30}. This shows the key that opens it: $here/backup.sh$where --show-key"
fi
set_env PANOPTES_SECRETS_DIR "$secrets"

# NATS reads these as a user of its own. Whoever has a strict umask has got them for themselves alone.
[[ ! -d $here/nats ]] || chmod -R a+rX "$here/nats" 2>/dev/null || [[ -z $(find "$here/nats" ! -perm -o=r) ]] || echo "note: NATS can't read $here/nats. Its owner has to run: chmod -R a+rX $here/nats"

echo "the settings are in $env_file, and the secrets in $secrets"
ui_port=$(get_env PANOPTES_UI_PORT)
echo "once it's running, the web UI is at https://$host:${ui_port:-8443}"
# OpenSearch doesn't start with less. In a terminal, sudo can ask for a password.
map_count() { PATH=$PATH:/usr/sbin:/sbin sysctl -n vm.max_map_count 2>/dev/null || echo 262144; }
raise_map_count() { echo vm.max_map_count=262144 | "$@" tee /etc/sysctl.d/99-panoptes.conf >/dev/null && "$@" sysctl -qp /etc/sysctl.d/99-panoptes.conf >/dev/null; }
if has_profile search && (($(map_count) < 262144)); then
	as_root=(sudo)
	((EUID != 0)) || as_root=(env)
	if [[ ${as_root[0]} == sudo ]] && ! sudo -n true 2>/dev/null; then
		echo "OpenSearch needs a higher vm.max_map_count, which takes this:

  echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-panoptes.conf && sudo sysctl -p /etc/sysctl.d/99-panoptes.conf
"
		[[ -t 0 ]] || as_root=(false)
	fi
	if raise_map_count "${as_root[@]}" && (($(map_count) >= 262144)); then
		echo "vm.max_map_count is 262144 now, in /etc/sysctl.d/99-panoptes.conf"
	fi
fi
# This doesn't need Docker, but the next step does, and an old one only fails at the one after that.
if command -v docker >/dev/null; then
	if ! docker=$(docker version --format '{{.Server.Version}}' 2>&1); then
		echo "note: this user can't use Docker: $(tail -n 1 <<<"$docker")"
		echo "      This allows it: sudo usermod -aG docker $(id -un)"
		echo "      Then log in again, and run this once more."
	elif [[ $docker =~ ^([0-9]+)\. ]] && ((BASH_REMATCH[1] < 28)); then
		echo "note: Panoptes needs Docker Engine 28 or newer; this host has $docker"
	elif top=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null) && git -C "$top" merge-base --is-ancestor HEAD origin/HEAD 2>/dev/null && { $worker || [[ $screenshots == on || $vnc == 1 || $cameras == 1 || -z $(compose ps --all --quiet) ]]; }; then
		# What's new here is of the same version as the source, if that's one that others can have too.
		fit_images "$(git -C "$top" rev-parse HEAD)" || say "couldn't get the images of this version, $(git -C "$top" rev-parse --short HEAD)"
	fi
fi
