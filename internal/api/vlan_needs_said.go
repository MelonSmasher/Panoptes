package api

import (
	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// How the API calls what vlan_needs.go finds.
var (
	saidOffers = map[offered]apiv1.WhatIfPulledResponse_Device_Service{
		offersDHCP: apiv1.WhatIfPulledResponse_Device_SERVICE_DHCP, offersDNS: apiv1.WhatIfPulledResponse_Device_SERVICE_DNS, offersDirectory: apiv1.WhatIfPulledResponse_Device_SERVICE_DIRECTORY,
		offersSignIn: apiv1.WhatIfPulledResponse_Device_SERVICE_SIGN_IN, offersFiles: apiv1.WhatIfPulledResponse_Device_SERVICE_FILES, offersDatabase: apiv1.WhatIfPulledResponse_Device_SERVICE_DATABASE,
		offersWeb: apiv1.WhatIfPulledResponse_Device_SERVICE_WEB,
	}
	saidFrom = map[needFrom]apiv1.WhatIfPulledResponse_Need_From{
		fromScopes: apiv1.WhatIfPulledResponse_Need_FROM_SCOPES, fromHeard: apiv1.WhatIfPulledResponse_Need_FROM_HEARD, fromSignIns: apiv1.WhatIfPulledResponse_Need_FROM_SIGN_INS, fromDNS: apiv1.WhatIfPulledResponse_Need_FROM_DNS,
	}
	saidShared = map[needShared]apiv1.WhatIfPulledResponse_Need_Shared{
		theOnlyOne: apiv1.WhatIfPulledResponse_Need_SHARED_ONLY_ONE, oneOfTwo: apiv1.WhatIfPulledResponse_Need_SHARED_ONE_OF_TWO, bothLost: apiv1.WhatIfPulledResponse_Need_SHARED_BOTH_LOST,
		partnerUnknown: apiv1.WhatIfPulledResponse_Need_SHARED_PARTNER_UNKNOWN,
	}
)

// say writes what a device is to others into the server of an answer. Its device has to be there, with everything else about it.
func (d *neededDevice) say(to *apiv1.WhatIfPulledResponse_Server) {
	to.Device.Critical = d.critical
	for _, o := range d.services {
		to.Device.Services = append(to.Device.Services, saidOffers[o])
	}
	for _, n := range d.needs {
		one := &apiv1.WhatIfPulledResponse_Need{From: saidFrom[n.from], Probably: n.probably, Number: uint32(n.number), Shared: saidShared[n.shared]} //nolint:gosec // it's a count
		for _, in := range n.networks {
			one.Networks = append(one.Networks, &apiv1.WhatIfPulledResponse_Need_Network{Cidr: in.net.String(), Number: uint32(in.number)}) //nolint:gosec // it's a count
		}
		to.Needs = append(to.Needs, one)
	}
}
