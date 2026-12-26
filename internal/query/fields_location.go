package query

// locationFields describe where a device is plugged in.
var locationFields = []*Field{
	{Name: "switch", Keys: AnyKey, Group: Location, Type: Ref, Phase: 4, Single: true, Example: "core-1",
		Doc: "The switch the device is connected to"},
	{Name: "switch.port", Keys: AnyKey, Group: Location, Type: Keyword, Phase: 4, Single: true, Example: "Gi1/0/12",
		Doc: "The switch port the device is connected to"},
	{Name: "port.speed", Keys: AnyKey, Group: Location, Type: Int, Phase: 4, Single: true, Min: 1, Max: 10_000_000, Speed: true, Example: "<1000",
		Doc: "How fast the device's switch port runs, in Mbit/s, or as in 100M and 2.5G"},
	{Name: "port.duplex", Keys: AnyKey, Group: Location, Type: Keyword, Phase: 4, Single: true, Example: "half", Values: []string{"half", "full"},
		Doc: "The duplex mode that the device's switch port runs in"},
	{Name: "port.errors", Keys: AnyKey, Group: Location, Type: Int, Phase: 4, Single: true, Min: 1, Max: 1<<31 - 1, Example: ">100",
		Doc: "How many frames went wrong on the device's switch port in the last 7 days"},
	{Name: "port.description", Keys: AnyKey, Group: Location, Type: Part, Phase: 4, Begins: 2, Inside: 4, InPlain: true, Example: "lobby",
		Doc: "Part of what's written on the device's switch port, or whole words in quotes"},
	{Name: "vlan", Keys: AnyKey, Group: Location, Type: Int, Phase: 4, Single: true, Min: 0, Max: 4094, Example: "30",
		Doc: "The VLAN the device was seen in on that port"},
	{Name: "ap", Keys: AnyKey, Group: Location, Type: Ref, Phase: 4, Single: true, Example: "ap-lobby",
		Doc: "The access point the device is connected through, over Wi-Fi or by a cable"},
	{Name: "lldp.name", Keys: AnyKey, Group: Location, Type: Name, Phase: 4, Example: "ap-3",
		Doc: "The system name announced over LLDP or CDP on that port"},
	{Name: "lldp.capabilities", Keys: AnyKey, Group: Location, Type: Keyword, Phase: 4, Example: "telephone",
		Doc: "A capability announced over LLDP or CDP on that port"},
}
