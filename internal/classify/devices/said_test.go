package devices

import (
	"maps"
	"testing"
)

// QNAP puts all attributes into one text. Whoever has several texts is left as they are.
func TestRecordsInOneText(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ text, want map[string]string }{
		"QNAP": {
			map[string]string{"accesstype": "http,accessPort=8080,model=TS-X99,displayModel=TS-999A,fwVer=9.8.7,fwBuildNum=20200105,serialNum=0A0A0A0A0A,myCloudNASName=Example"},
			map[string]string{"accesstype": "http", "accessport": "8080", "model": "TS-X99", "displaymodel": "TS-999A", "fwver": "9.8.7", "fwbuildnum": "20200105", "serialnum": "0A0A0A0A0A", "mycloudnasname": "Example"},
		},
		"a name with a comma":  {map[string]string{"a": "1,name=Den, upstairs,b=2"}, map[string]string{"a": "1", "name": "Den, upstairs", "b": "2"}},
		"one that repeats":     {map[string]string{"a": "1,b=2,A=3,b=4"}, map[string]string{"a": "1", "b": "2"}},
		"nothing in between":   {map[string]string{"a": ",b=,c="}, map[string]string{"a": "", "b": "", "c": ""}},
		"several texts":        {map[string]string{"a": "1,b=2", "c": "3"}, map[string]string{"a": "1,b=2", "c": "3"}},
		"Apple's numbers":      {map[string]string{"features": "0x5A7FFFF7,0x1E"}, map[string]string{"features": "0x5A7FFFF7,0x1E"}},
		"Apple's model, color": {map[string]string{"model": "MacPro7,1@ECOLOR=226,226,224"}, map[string]string{"model": "MacPro7,1@ECOLOR=226,226,224"}},
		"none":                 {nil, nil},
	} {
		if got := apart(tt.text); !maps.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}
