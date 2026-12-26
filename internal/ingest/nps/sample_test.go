package nps

import "time"

const testMAC = "02:00:5e:00:53:01"

// sampleRecord is a wireless sign-in of a person, as a script sends it that doesn't know about the names of Wi-Fi yet.
func sampleRecord(at time.Time) Record {
	return Record{Event: 6272, At: at, Number: 1, MAC: testMAC, Port: "Wi-Fi", Account: `EXAMPLE\sam`, SID: "S-1-5-21-1-2-3-4", NASAddress: "192.0.2.1"}
}
