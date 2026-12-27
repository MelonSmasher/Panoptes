package outbox

import eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"

// AboutOneDevice reports whether an event only says what one device does or is: that it's there or gone, has another
// address, name or place, or what answers on it. If that device is a visitor, nobody wants to hear of it. What's wrong
// with the network is news whoever is behind it, such as two hosts that have one address, or a server that hands
// out addresses and shouldn't.
func AboutOneDevice(ev *eventsv1.Event) bool {
	switch ev.GetDetail().(type) {
	case *eventsv1.Event_DeviceNew, *eventsv1.Event_DeviceReturned, *eventsv1.Event_DeviceStale, *eventsv1.Event_DeviceRetired,
		*eventsv1.Event_DeviceIpChanged, *eventsv1.Event_DeviceHostnameChanged, *eventsv1.Event_DeviceClassified, *eventsv1.Event_DeviceUpdated, *eventsv1.Event_DeviceMerged,
		*eventsv1.Event_DeviceMoved, *eventsv1.Event_DeviceVlanChanged, *eventsv1.Event_DeviceNewOnPort, *eventsv1.Event_DeviceRoundsOff, *eventsv1.Event_DeviceWhoseChanged,
		*eventsv1.Event_DeviceSingleUnread, *eventsv1.Event_DeviceSingleReadAgain,
		*eventsv1.Event_ServiceOpened, *eventsv1.Event_ServiceClosed, *eventsv1.Event_ServiceCertChanged, *eventsv1.Event_ServiceCertExpiring,
		*eventsv1.Event_ServiceHostkeyChanged, *eventsv1.Event_ServiceDatabaseOpen, *eventsv1.Event_ServiceUncommon, *eventsv1.Event_ServicePageChanged, *eventsv1.Event_ServiceSiteChanged,
		*eventsv1.Event_VulnNew, *eventsv1.Event_VulnKev, *eventsv1.Event_VulnEpss, *eventsv1.Event_VulnNamed:
		return true
	}
	return false
}
