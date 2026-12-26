package query

import "github.com/melonsmasher/panoptes/internal/classify"

// serviceFields describe a service, as far as listening to the network can tell. Probing
// adds to these; see fields_enrichment.go.
var serviceFields = []*Field{
	{Name: "port", Keys: AnyKey, Group: Service, Type: Int, Phase: 3, Single: true, Min: 0, Max: 65535, Example: "22",
		Doc: "The port the service is on"},
	{Name: "transport", Keys: AnyKey, Group: Service, Type: Keyword, Phase: 3, Single: true, Example: "udp",
		Values: []string{"tcp", "udp"},
		Doc:    "The transport the service uses"},
	{Name: "protocol", Keys: AnyKey, Aliases: []string{"shodan.module", "module", "service"}, Group: Service, Type: Keyword, Phase: 3, Single: true, Example: "ssh",
		Values: append(classify.Protocols(), classify.ProtocolsOverTLS()...), Spellings: classify.ProtocolSpellings, WithTLS: "has_ssl", InText: true,
		Doc: "The application protocol the service speaks"},
	{Name: "source", Keys: AnyKey, Group: Service, Type: Keyword, Phase: 3, Single: true, Example: "passive",
		Values: []string{"passive", "active"}, Spellings: sourceSpellings,
		Doc: "Whether the service was overheard (passive) or probed (active)"},
	{Name: "data", Keys: AnyKey, Aliases: []string{"banner"}, Group: Service, Type: Text, Phase: 3, FreeText: true, Example: "OpenSSH",
		Doc: "Words in the service's banner"},
	{Name: "service.text", Keys: AnyKey, Group: Service, Type: Text, Phase: 3, AnyText: true, Example: "OpenSSH",
		Doc: "Words in the service's banner, or in the text on its screenshot"},
	{Name: "service.first_seen", Keys: AnyKey, Group: Service, Type: Time, Phase: 5, Single: true, Path: "first_seen", Example: "<7d",
		Doc: "When the service was first seen: a date, or an age"},

	{Name: "mdns.service", Keys: AnyKey, Group: Service, Type: Keyword, Phase: 3, Single: true, Example: "_ipp._tcp",
		Doc: "The service type announced over mDNS"},
	{Name: "mdns.name", Keys: AnyKey, Group: Service, Type: Words, Phase: 3, Single: true, Example: "Front Desk Printer",
		Doc: "Words in the instance name announced over mDNS"},

	{Name: "netbios.name", Keys: AnyKey, Group: Service, Type: Keyword, Phase: 3, Single: true, Example: "DESK-12",
		Doc: "The NetBIOS computer name"},
	{Name: "netbios.workgroup", Keys: AnyKey, Group: Service, Type: Keyword, Phase: 3, Single: true, Example: "WORKGROUP",
		Doc: "The NetBIOS workgroup or domain"},

	{Name: "upnp.nt", Keys: AnyKey, Aliases: []string{"upnp.st"}, Group: Service, Type: Words, Phase: 3, Single: true, Example: "MediaRenderer",
		Doc: "Words in the type of thing announced over SSDP"},
	{Name: "upnp.usn", Keys: AnyKey, Group: Service, Type: Words, Phase: 3, Single: true, Example: "uuid:00000000-0000-0000-0000-000000000001",
		Doc: "Words in the unique service name announced over SSDP"},
	{Name: "upnp.server", Keys: AnyKey, Group: Service, Type: Words, Phase: 3, Single: true, Example: "MiniUPnPd",
		Doc: "Words in the software named by an SSDP announcement"},
	{Name: "upnp.location", Keys: AnyKey, Group: Service, Type: Words, Phase: 3, Single: true, Example: "rootDesc.xml",
		Doc: "Words in the description address announced over SSDP"},
}
