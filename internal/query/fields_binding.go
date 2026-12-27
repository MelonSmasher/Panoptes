package query

// bindingFields describe an address the device holds, or last held if it hasn't been seen lately.
var bindingFields = []*Field{
	{Name: "ip", Keys: AnyKey, Group: Binding, Type: IP, Phase: 3, Single: true, Pinpoints: true, Example: "192.0.2.10",
		Doc: "An address the device holds, or last held if it hasn't been seen lately"},
	{Name: "net", Keys: AnyKey, Aliases: []string{"subnet", "cidr"}, Group: Binding, Type: Net, Phase: 3, Single: true, Path: "ip", Example: "192.0.2.0/24",
		Doc: "A range that one of the device's addresses is in"},
	{Name: "aspace", Keys: AnyKey, Group: Binding, Type: Ref, Phase: 3, Single: true, Example: "main",
		Doc: "The address space the address belongs to"},
}
