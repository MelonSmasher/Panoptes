// Package called decides what a device is called wherever its name stands: in lists, on its page, in alerts, in the
// timeline, on the map and in files.
//
// A name that people gave comes first, and stays as it is. A generic name, one that every device of a kind calls
// itself until somebody changes it, gets the end of the device's MAC address: "iPhone ·91:3f:a2". It gets it even if
// no other device is called the same. So the name doesn't change when a second iPhone arrives.
//
// All of it is SQL, since most names are read in the middle of a query. Whoever has the name already asks with Again.
// The search index keeps the plain names, so searches, and whatever is saved as one, find the same as ever.
package called

import "strings"

// Name is what to call a device d in a query: Own, or else its address or its MAC address. Most devices on a new
// network have no name. It's NULL for a device that has never had any of them.
const Name = `coalesce(` + Own + `,
	` + address + `,
	(SELECT m.mac::text FROM device_macs m WHERE m.org_id = d.org_id AND m.device_id = d.device_id ORDER BY m.mac LIMIT 1),
	(SELECT host(b.ip) FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id ORDER BY b.closed_at DESC, family(b.ip), b.ip LIMIT 1))`

// Own is the name of a device d in a query, or NULL if it has none. Only a polled device can have one that isn't in
// device_names. Without the condition, Postgres would look for each of thousands of hosts among all switches.
const Own = `coalesce(
	CASE WHEN d.kind = 'infrastructure' THEN (SELECT ` + apart + ` FROM all_device_names n WHERE n.org_id = d.org_id AND n.device_id = d.device_id
		ORDER BY array_position(ARRAY['user', 'settings', 'snmp', 'dhcp', 'lease', 'sign_in', 'mdns', 'netbios', 'rdns'], n.source), n.last_seen DESC, n.name LIMIT 1) END,
	(SELECT ` + apart + ` FROM device_names n WHERE n.org_id = d.org_id AND n.device_id = d.device_id
		ORDER BY array_position(ARRAY['user', 'dhcp', 'lease', 'sign_in', 'mdns', 'netbios', 'rdns'], n.source), n.last_seen DESC, n.name LIMIT 1))`

// Again is a query for what to call devices whose primary names are known already, such as those that a search has
// found. $1 is the organization, and $2, $3 and $4 are the devices, their names and where each name is from. It returns
// a device and a name for each that's called something else.
const Again = `SELECT n.device_id, ` + apart + ` FROM unnest($2::text[], $3::text[], $4::text[]) n (device_id, name, source)
	JOIN devices d ON d.org_id = $1 AND d.device_id = n.device_id WHERE ` + needsMore

// Generic is an SQL condition: that a name, which is an SQL expression, says nothing about which device it is.
func Generic(name string) string {
	return `split_part(` + name + `, '.', 1) ~* '` + Pattern + `'`
}

// needsMore says whether a name n alone doesn't tell the device d apart. A device can also call itself something that
// looks as if it had the end of a MAC address already. It gets the real one behind that.
const needsMore = `(n.source NOT IN ('user', 'settings') AND (split_part(n.name, '.', 1) ~* '` + Pattern + `' OR n.name ~ '[·•‧∙⋅・]\s*[0-9a-fA-F]'))`

// apart is a name n of the device d, with what tells it apart if it needs that.
const apart = `CASE WHEN ` + needsMore + ` THEN n.name || coalesce(' ·' || ` + end + `, '') ELSE n.name END`

// end is what tells a device d apart from others with the same name.
//
//   - The last six digits of its MAC address. With several it's the lowest that isn't randomized, or else the lowest.
//   - If that MAC address is another device's in another address space, its address space too.
//   - Without a MAC address it's the address that it has or had.
//
// Whether an address is randomized goes by its second digit alone. That can't change, and neither should this.
const end = `coalesce(
	(SELECT right(m.mac::text, 8) || coalesce(' (' || s.name || ')', '') FROM device_macs m
		LEFT JOIN address_spaces s ON s.org_id = m.org_id AND s.address_space_id = m.address_space_id
		WHERE m.org_id = d.org_id AND m.device_id = d.device_id
		ORDER BY ` + lowest + ` LIMIT 1),
	` + address + `,
	(SELECT host(b.ip) FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id ORDER BY b.closed_at DESC, family(b.ip), b.ip LIMIT 1))`

// MAC is a query for the MAC address that tells a device d apart, with its vendor. It has no row for a device without one.
const MAC = `SELECT m.mac::text AS mac, m.vendor FROM device_macs m WHERE m.org_id = d.org_id AND m.device_id = d.device_id ORDER BY ` + lowest + ` LIMIT 1`

// lowest is the order of a device's MAC addresses m: those that nobody made up first.
const lowest = `m.mac & '02:00:00:00:00:00' <> '00:00:00:00:00:00', m.mac, m.address_space_id`

// address is the one that a device d has now.
const address = `(SELECT host(b.ip) FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.closed_at IS NULL
		ORDER BY b.contested, family(b.ip), b.ip << 'fe80::/10', b.last_observed DESC, b.ip LIMIT 1)`

// Pattern is a regular expression for the first part of a generic name, whatever the case. It means the same to
// Postgres and to Go. It has no apostrophes.
//
// Names with somebody's in it aren't generic ("Annas-iPhone"), and neither are those that a system makes up for each
// device: Windows calls each computer DESKTOP- and seven characters of its own. What somebody has to think of for one
// device, such as "nas" or "printer", stays as well.
const Pattern = `^((` + apple + `|` + android + `|` + others + `)` + number + `|(` + words + `|` + systems + `)` + second + `)$`

const (
	// number is what a device or a DHCP server puts behind a name that's taken.
	number = `([ _-]*[(]?[0-9]{1,2}[)]?)?`

	// second is the same for what people can also have numbered by themselves. "pc-12" is one of many, and says which.
	second = `([ _-]*[(]?[2-9][)]?)?`

	apple = `iphone([ _-]*(se|mini|plus|pro|max|air|x|xs|xr|[0-9]{1,2}[a-z]?))*|ipad([ _-]*(air|mini|pro|[0-9]{1,2}))*|ipod([ _-]*touch)?` +
		`|macbook([ _-]*(air|pro|neo))*|imac([ _-]*pro)?|mac([ _-]*(mini|studio|pro))?|homepod([ _-]*mini)?|(apple[ _-]*)?watch([ _-]*(se|ultra|series))*|apple[ _-]*tv([ _-]*4k)?`

	// A model can be a single letter here, so parts that aren't numbers need something in between: together, they'd
	// spell any word.
	android = `android([ _-].*)?|(samsung[ _-]*)?galaxy([ _-]+(tab|note|watch|book|buds|fold|flip|xcover|ultra|plus|lite|fe|pro|max|active|classic|4g|5g|lte|wifi|[a-z]{0,2}[0-9]{1,3}[a-z]?[+]?|[a-z])|[0-9]{1,3}[a-z]?)*` +
		`|samsung|(samsung[ _-]*)?sm-[a-z][0-9]{3,4}[a-z0-9]*|(google[ _-]*)?pixel([ _-]*(pro|xl|fold|tablet|watch|[0-9]{1,2}a?|c))*` +
		`|(xiaomi|redmi|poco|oneplus|huawei|honor|oppo|vivo|realme|nokia|motorola|moto|fairphone|infinix|tecno|xperia)` +
		`([ _-]+(redmi|poco|note|nord|mate|nova|magic|find|reno|edge|razr|power|play|stylus|lite|pro|plus|ultra|max|mini|neo|fe|4g|5g|[a-z]{0,2}[0-9]{1,4}[a-z]{0,2}|[a-z])|[0-9]{1,4}[a-z]{0,2})*`

	others = `chromecast([ _-]*(ultra|audio))*|google[ _-]*(home|nest)([ _-]*(mini|hub|max|audio))*|xbox([ _-]*(one|series|[xs]))*|ps[345]|playstation|fire[ _-]*(tv|tablet)`

	// words are how people call such a device in their language, if they don't say which one.
	words = `(smart|mobile|cell)?[ _-]*phone|handy|smartphone|telefon|telefono|teléfono|telefone|telefoon|telefoni|téléphone|móvil|movil|celular|cellulare|puhelin|mobil|телефон|смартфон` +
		`|手机|手機|电话|電話|スマートフォン|スマホ|携帯|휴대폰|스마트폰` +
		`|tablet|tablette|tableta|tablett|планшет|平板|平板电脑|タブレット|태블릿` +
		`|computer|pc|laptop|notebook|rechner|ordinateur|ordenador|portátil|portatil|portable|computador|computadora|dator|datamaskin|tietokone|komputer|počítač|компьютер|ноутбук` +
		`|电脑|電腦|笔记本|パソコン|ノートパソコン|컴퓨터|노트북`

	systems = `localhost|localhost-live|unknown|none|null|[(]none[)]|hostname|default|user|linux|ubuntu|debian|fedora|kali|archlinux|alpine|raspberry[ _-]*pi|raspberry|openwrt|lede|espressif|windows|windows-phone`
)

// Reads returns the pattern for Go, which doesn't ignore the case by itself.
func Reads() string { return `(?i)` + strings.TrimSpace(Pattern) }
