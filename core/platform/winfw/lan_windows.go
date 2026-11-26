package winfw

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// permitPrefixes allows outbound connections to and inbound connections from
// the given IPv4 prefixes (the local network, link-local, multicast and
// broadcast), so other devices at home stay reachable with the VPN on.
// IPv6 prefixes are ignored: the tunnel blocks IPv6 except NDP.
func permitPrefixes(session uintptr, baseObjects *baseObjects, weight uint8, prefixes []netip.Prefix) error {
	for _, p := range prefixes {
		if !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		addr := wtFwpV4AddrAndMask{
			addr: binary.BigEndian.Uint32(p.Addr().AsSlice()),
			mask: ^uint32(0) << (32 - p.Bits()),
		}
		condition := wtFwpmFilterCondition0{
			fieldKey:  cFWPM_CONDITION_IP_REMOTE_ADDRESS,
			matchType: cFWP_MATCH_EQUAL,
			conditionValue: wtFwpConditionValue0{
				_type: cFWP_V4_ADDR_MASK,
				value: uintptr(unsafe.Pointer(&addr)),
			},
		}
		filter := wtFwpmFilter0{
			providerKey:         &baseObjects.provider,
			subLayerKey:         baseObjects.filters,
			weight:              filterWeight(weight),
			numFilterConditions: 1,
			filterCondition:     (*wtFwpmFilterCondition0)(unsafe.Pointer(&condition)),
			action:              wtFwpmAction0{_type: cFWP_ACTION_PERMIT},
		}
		for _, l := range []struct {
			name  string
			layer windows.GUID
		}{
			{"Permit outbound to local network " + p.String(), cFWPM_LAYER_ALE_AUTH_CONNECT_V4},
			{"Permit inbound from local network " + p.String(), cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4},
		} {
			displayData, err := createWtFwpmDisplayData0(l.name, "")
			if err != nil {
				return wrapErr(err)
			}
			filter.displayData = *displayData
			filter.layerKey = l.layer
			filterID := uint64(0)
			if err := fwpmFilterAdd0(session, &filter, 0, &filterID); err != nil {
				return wrapErr(fmt.Errorf("%s: %w", l.name, err))
			}
		}
	}
	return nil
}
