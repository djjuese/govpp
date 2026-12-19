package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"go.fd.io/govpp"
	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/adapter/statsclient"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/core"

	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/ethernet_types"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/fib_types"
	interfaces "go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/interface"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/interface_types"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/ip"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/ip_neighbor"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/ip_types"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/ipsec"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/ipsec_types"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/lcp"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/tunnel_types"
	"go.fd.io/govpp/cmd/vpp-ipsec-ctl/binapi/vpe"
)

// GatewayConfig is the declarative YAML schema aligned with GM/T 0023-2023 Section 8.1.
type GatewayConfig struct {
	AsyncCrypto bool              `yaml:"async_crypto" json:"async_crypto"`
	Interfaces  []InterfaceConfig `yaml:"interfaces" json:"interfaces"`
	Neighbors   []NeighborConfig  `yaml:"neighbors" json:"neighbors"`
	Routes      []RouteConfig     `yaml:"routes" json:"routes"`
	LCP         []LCPConfig       `yaml:"lcp" json:"lcp"`
	SPDs        []SPDConfig       `yaml:"spds" json:"spds"`
	SAs         []SAConfig        `yaml:"sas" json:"sas"`
	Policies    []PolicyConfig    `yaml:"policies" json:"policies"`
	Tunnels     []TunnelConfig    `yaml:"tunnels" json:"tunnels"`
}

type InterfaceConfig struct {
	Name        string        `yaml:"name" json:"name"`
	AdminUp     bool          `yaml:"admin_up" json:"admin_up"`
	MTU         uint32        `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	Addresses   []string      `yaml:"addresses,omitempty" json:"addresses,omitempty"`
	RxPlacement []RxPlacement `yaml:"rx_placement,omitempty" json:"rx_placement,omitempty"`
}

type RxPlacement struct {
	Queue  uint32 `yaml:"queue" json:"queue"`
	Worker uint32 `yaml:"worker" json:"worker"`
}

type NeighborConfig struct {
	Interface string `yaml:"interface" json:"interface"`
	IP        string `yaml:"ip" json:"ip"`
	MAC       string `yaml:"mac" json:"mac"`
	Static    bool   `yaml:"static" json:"static"`
}

type RouteConfig struct {
	Prefix    string `yaml:"prefix" json:"prefix"`
	NextHop   string `yaml:"next_hop,omitempty" json:"next_hop,omitempty"`
	Interface string `yaml:"interface" json:"interface"`
	TableID   uint32 `yaml:"table_id,omitempty" json:"table_id,omitempty"`
}

type LCPConfig struct {
	VPPInterface  string `yaml:"vpp_interface" json:"vpp_interface"`
	HostInterface string `yaml:"host_interface" json:"host_interface"`
	Netns         string `yaml:"netns,omitempty" json:"netns,omitempty"`
}

type SPDConfig struct {
	ID        uint32 `yaml:"id" json:"id"`
	Interface string `yaml:"interface" json:"interface"`
}

type SAConfig struct {
	ID         uint32 `yaml:"id" json:"id"`
	SPI        uint32 `yaml:"spi" json:"spi"`
	CryptoAlg  string `yaml:"crypto_alg" json:"crypto_alg"`
	CryptoKey  string `yaml:"crypto_key" json:"crypto_key"`
	IntegAlg   string `yaml:"integ_alg,omitempty" json:"integ_alg,omitempty"`
	IntegKey   string `yaml:"integ_key,omitempty" json:"integ_key,omitempty"`
	Salt       uint32 `yaml:"salt,omitempty" json:"salt,omitempty"`
	TunnelSrc  string `yaml:"tunnel_src,omitempty" json:"tunnel_src,omitempty"`
	TunnelDst  string `yaml:"tunnel_dst,omitempty" json:"tunnel_dst,omitempty"`
	Inbound    bool   `yaml:"inbound" json:"inbound"`
	Async      bool   `yaml:"async" json:"async"`
	AntiReplay uint32 `yaml:"anti_replay,omitempty" json:"anti_replay,omitempty"`
	UDPEncap   bool   `yaml:"udp_encap,omitempty" json:"udp_encap,omitempty"`
}

type PolicyConfig struct {
	SpdID       uint32 `yaml:"spd_id" json:"spd_id"`
	Priority    int32  `yaml:"priority" json:"priority"`
	Outbound    bool   `yaml:"outbound" json:"outbound"`
	Action      string `yaml:"action" json:"action"` // protect | bypass | discard
	SaID        uint32 `yaml:"sa_id,omitempty" json:"sa_id,omitempty"`
	Protocol    uint8  `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	LocalStart  string `yaml:"local_start" json:"local_start"`
	LocalStop   string `yaml:"local_stop" json:"local_stop"`
	RemoteStart string `yaml:"remote_start" json:"remote_start"`
	RemoteStop  string `yaml:"remote_stop" json:"remote_stop"`
	LocalPort0  uint16 `yaml:"local_port_start,omitempty" json:"local_port_start,omitempty"`
	LocalPort1  uint16 `yaml:"local_port_stop,omitempty" json:"local_port_stop,omitempty"`
	RemotePort0 uint16 `yaml:"remote_port_start,omitempty" json:"remote_port_start,omitempty"`
	RemotePort1 uint16 `yaml:"remote_port_stop,omitempty" json:"remote_port_stop,omitempty"`
}

type TunnelConfig struct {
	Instance uint32   `yaml:"instance" json:"instance"`
	SaOut    uint32   `yaml:"sa_out" json:"sa_out"`
	SaIn     []uint32 `yaml:"sa_in" json:"sa_in"`
	Routes   []string `yaml:"routes,omitempty" json:"routes,omitempty"`
}

var (
	flagAPISock   string
	flagStatsSock string
)

func connectAPI() (*core.Connection, api.Channel, error) {
	conn, err := govpp.Connect(flagAPISock)
	if err != nil {
		return nil, nil, fmt.Errorf("connect VPP API %s: %w", flagAPISock, err)
	}
	ch, err := conn.NewAPIChannel()
	if err != nil {
		conn.Disconnect()
		return nil, nil, fmt.Errorf("open API channel: %w", err)
	}
	return conn, ch, nil
}

func getIfMap(ch api.Channel) (map[string]interface_types.InterfaceIndex, map[interface_types.InterfaceIndex]string, error) {
	byName := make(map[string]interface_types.InterfaceIndex)
	byIdx := make(map[interface_types.InterfaceIndex]string)
	reqCtx := ch.SendMultiRequest(&interfaces.SwInterfaceDump{})
	for {
		msg := &interfaces.SwInterfaceDetails{}
		stop, err := reqCtx.ReceiveReply(msg)
		if stop {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		name := strings.TrimRight(msg.InterfaceName, "\x00")
		byName[name] = msg.SwIfIndex
		byIdx[msg.SwIfIndex] = name
	}
	return byName, byIdx, nil
}

func parseAddr(s string) (ip_types.Address, error) {
	if s == "" {
		return ip_types.ParseAddress("0.0.0.0")
	}
	return ip_types.ParseAddress(s)
}

func parseCryptoAlg(s string) (ipsec_types.IpsecCryptoAlg, error) {
	switch strings.ToLower(s) {
	case "", "none":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_NONE, nil
	case "aes-cbc-128":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CBC_128, nil
	case "aes-cbc-192":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CBC_192, nil
	case "aes-cbc-256":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CBC_256, nil
	case "aes-ctr-128":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CTR_128, nil
	case "aes-ctr-256":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CTR_256, nil
	case "aes-gcm-128":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_GCM_128, nil
	case "aes-gcm-192":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_GCM_192, nil
	case "aes-gcm-256":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_AES_GCM_256, nil
	case "sm4-cbc-128", "sm4-cbc":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_SM4_CBC_128, nil
	case "sm4-gcm-128", "sm4-gcm":
		return ipsec_types.IPSEC_API_CRYPTO_ALG_SM4_GCM_128, nil
	default:
		return 0, fmt.Errorf("unsupported crypto_alg: %s", s)
	}
}

func parseIntegAlg(s string) (ipsec_types.IpsecIntegAlg, error) {
	switch strings.ToLower(s) {
	case "", "none":
		return ipsec_types.IPSEC_API_INTEG_ALG_NONE, nil
	case "sha-256-96":
		return ipsec_types.IPSEC_API_INTEG_ALG_SHA_256_96, nil
	case "sha-256-128":
		return ipsec_types.IPSEC_API_INTEG_ALG_SHA_256_128, nil
	case "sha-384-192":
		return ipsec_types.IPSEC_API_INTEG_ALG_SHA_384_192, nil
	case "sha-512-256":
		return ipsec_types.IPSEC_API_INTEG_ALG_SHA_512_256, nil
	case "sm3-96":
		return ipsec_types.IPSEC_API_INTEG_ALG_SM3_96, nil
	case "sm3-128", "sm3":
		return ipsec_types.IPSEC_API_INTEG_ALG_SM3_128, nil
	default:
		return 0, fmt.Errorf("unsupported integ_alg: %s", s)
	}
}

func parseKey(hexStr string) (ipsec_types.Key, error) {
	var k ipsec_types.Key
	if hexStr == "" {
		return k, nil
	}
	b, err := hex.DecodeString(strings.ReplaceAll(hexStr, ":", ""))
	if err != nil {
		return k, err
	}
	if len(b) > 128 {
		return k, fmt.Errorf("key too long: %d", len(b))
	}
	k.Length = uint8(len(b))
	copy(k.Data[:], b)
	return k, nil
}

func buildSadEntry(sa SAConfig) (ipsec_types.IpsecSadEntryV4, error) {
	calg, err := parseCryptoAlg(sa.CryptoAlg)
	if err != nil {
		return ipsec_types.IpsecSadEntryV4{}, err
	}
	ckey, err := parseKey(sa.CryptoKey)
	if err != nil {
		return ipsec_types.IpsecSadEntryV4{}, err
	}
	ialg, err := parseIntegAlg(sa.IntegAlg)
	if err != nil {
		return ipsec_types.IpsecSadEntryV4{}, err
	}
	ikey, err := parseKey(sa.IntegKey)
	if err != nil {
		return ipsec_types.IpsecSadEntryV4{}, err
	}
	var flags ipsec_types.IpsecSadFlags
	var tun tunnel_types.Tunnel
	if sa.TunnelSrc != "" && sa.TunnelDst != "" {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_IS_TUNNEL
		src, err := parseAddr(sa.TunnelSrc)
		if err != nil {
			return ipsec_types.IpsecSadEntryV4{}, err
		}
		dst, err := parseAddr(sa.TunnelDst)
		if err != nil {
			return ipsec_types.IpsecSadEntryV4{}, err
		}
		tun.Src = src
		tun.Dst = dst
		tun.SwIfIndex = interface_types.InterfaceIndex(^uint32(0))
	}
	if sa.Inbound {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_IS_INBOUND
	}
	if sa.Async {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_ASYNC
	}
	if sa.AntiReplay > 0 {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_USE_ANTI_REPLAY
	}
	if sa.UDPEncap {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_UDP_ENCAP
	}
	return ipsec_types.IpsecSadEntryV4{
		SadID:                sa.ID,
		Spi:                  sa.SPI,
		Protocol:             ipsec_types.IPSEC_API_PROTO_ESP,
		CryptoAlgorithm:      calg,
		CryptoKey:            ckey,
		IntegrityAlgorithm:   ialg,
		IntegrityKey:         ikey,
		Flags:                flags,
		Tunnel:               tun,
		Salt:                 sa.Salt,
		UDPSrcPort:           4500,
		UDPDstPort:           4500,
		AntiReplayWindowSize: sa.AntiReplay,
	}, nil
}

func cmdApply(cfgPath string) error {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg GatewayConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse YAML: %w", err)
	}

	conn, ch, err := connectAPI()
	if err != nil {
		return err
	}
	defer conn.Disconnect()
	defer ch.Close()

	// Print VPP version
	verReply := &vpe.ShowVersionReply{}
	if err := ch.SendRequest(&vpe.ShowVersion{}).ReceiveReply(verReply); err == nil {
		fmt.Printf("Connected to VPP %s\n", strings.TrimRight(verReply.Version, "\x00"))
	}

	ifMap, _, err := getIfMap(ch)
	if err != nil {
		return err
	}

	// 1. Interfaces
	for _, ifc := range cfg.Interfaces {
		swIdx, ok := ifMap[ifc.Name]
		if !ok {
			return fmt.Errorf("interface %q not found in VPP", ifc.Name)
		}
		if ifc.MTU > 0 {
			rep := &interfaces.SwInterfaceSetMtuReply{}
			if err := ch.SendRequest(&interfaces.SwInterfaceSetMtu{
				SwIfIndex: swIdx,
				Mtu:       []uint32{ifc.MTU, 0, 0, 0},
			}).ReceiveReply(rep); err != nil || rep.Retval != 0 {
				return fmt.Errorf("set mtu %s: err=%v rv=%d", ifc.Name, err, rep.Retval)
			}
		}
		var flags interface_types.IfStatusFlags
		if ifc.AdminUp {
			flags = interface_types.IF_STATUS_API_FLAG_ADMIN_UP
		}
		repFlag := &interfaces.SwInterfaceSetFlagsReply{}
		if err := ch.SendRequest(&interfaces.SwInterfaceSetFlags{
			SwIfIndex: swIdx,
			Flags:     flags,
		}).ReceiveReply(repFlag); err != nil || repFlag.Retval != 0 {
			return fmt.Errorf("set flags %s: err=%v rv=%d", ifc.Name, err, repFlag.Retval)
		}
		for _, cidr := range ifc.Addresses {
			pfx, err := ip_types.ParseAddressWithPrefix(cidr)
			if err != nil {
				return fmt.Errorf("parse address %s: %w", cidr, err)
			}
			repAddr := &interfaces.SwInterfaceAddDelAddressReply{}
			if err := ch.SendRequest(&interfaces.SwInterfaceAddDelAddress{
				SwIfIndex: swIdx,
				IsAdd:     true,
				Prefix:    pfx,
			}).ReceiveReply(repAddr); err != nil {
				return fmt.Errorf("add addr %s on %s: %w", cidr, ifc.Name, err)
			}
		}
		for _, rxp := range ifc.RxPlacement {
			repRx := &interfaces.SwInterfaceSetRxPlacementReply{}
			if err := ch.SendRequest(&interfaces.SwInterfaceSetRxPlacement{
				SwIfIndex: swIdx,
				QueueID:   rxp.Queue,
				WorkerID:  rxp.Worker,
			}).ReceiveReply(repRx); err != nil || repRx.Retval != 0 {
				return fmt.Errorf("set rx-placement %s q%d->w%d: err=%v rv=%d", ifc.Name, rxp.Queue, rxp.Worker, err, repRx.Retval)
			}
		}
	}

	// 2. LCP pairs
	for _, l := range cfg.LCP {
		swIdx, ok := ifMap[l.VPPInterface]
		if !ok {
			return fmt.Errorf("lcp vpp interface %q not found", l.VPPInterface)
		}
		rep := &lcp.LcpItfPairAddDelV3Reply{}
		if err := ch.SendRequest(&lcp.LcpItfPairAddDelV3{
			IsAdd:      true,
			SwIfIndex:  swIdx,
			HostIfName: l.HostInterface,
			HostIfType: lcp.LCP_API_ITF_HOST_TAP,
			Netns:      l.Netns,
		}).ReceiveReply(rep); err != nil {
			return fmt.Errorf("lcp create %s->%s: %w", l.VPPInterface, l.HostInterface, err)
		}
	}

	// 3. Static Neighbors
	for _, n := range cfg.Neighbors {
		swIdx, ok := ifMap[n.Interface]
		if !ok {
			return fmt.Errorf("neighbor interface %q not found", n.Interface)
		}
		addr, err := parseAddr(n.IP)
		if err != nil {
			return err
		}
		mac, err := ethernet_types.ParseMacAddress(n.MAC)
		if err != nil {
			return err
		}
		var nflags ip_neighbor.IPNeighborFlags
		if n.Static {
			nflags = ip_neighbor.IP_API_NEIGHBOR_FLAG_STATIC
		}
		rep := &ip_neighbor.IPNeighborAddDelReply{}
		if err := ch.SendRequest(&ip_neighbor.IPNeighborAddDel{
			IsAdd: true,
			Neighbor: ip_neighbor.IPNeighbor{
				SwIfIndex:  swIdx,
				Flags:      nflags,
				MacAddress: mac,
				IPAddress:  addr,
			},
		}).ReceiveReply(rep); err != nil || rep.Retval != 0 {
			return fmt.Errorf("add neighbor %s %s: err=%v rv=%d", n.Interface, n.IP, err, rep.Retval)
		}
	}

	// 4. IPsec Async Mode
	repAsync := &ipsec.IpsecSetAsyncModeReply{}
	if err := ch.SendRequest(&ipsec.IpsecSetAsyncMode{AsyncEnable: cfg.AsyncCrypto}).ReceiveReply(repAsync); err != nil || repAsync.Retval != 0 {
		return fmt.Errorf("set ipsec async mode: err=%v rv=%d", err, repAsync.Retval)
	}

	// 5. SPDs
	for _, s := range cfg.SPDs {
		rep := &ipsec.IpsecSpdAddDelReply{}
		_ = ch.SendRequest(&ipsec.IpsecSpdAddDel{IsAdd: true, SpdID: s.ID}).ReceiveReply(rep)
		if s.Interface != "" {
			swIdx, ok := ifMap[s.Interface]
			if !ok {
				return fmt.Errorf("spd interface %q not found", s.Interface)
			}
			repBind := &ipsec.IpsecInterfaceAddDelSpdReply{}
			if err := ch.SendRequest(&ipsec.IpsecInterfaceAddDelSpd{
				IsAdd:     true,
				SwIfIndex: swIdx,
				SpdID:     s.ID,
			}).ReceiveReply(repBind); err != nil {
				return fmt.Errorf("bind spd %d to %s: %w", s.ID, s.Interface, err)
			}
		}
	}

	// 6. SAs
	for _, sa := range cfg.SAs {
		entry, err := buildSadEntry(sa)
		if err != nil {
			return err
		}
		rep := &ipsec.IpsecSadEntryAddV2Reply{}
		if err := ch.SendRequest(&ipsec.IpsecSadEntryAddV2{Entry: entry}).ReceiveReply(rep); err != nil || rep.Retval != 0 {
			return fmt.Errorf("add SA %d (spi=%d): err=%v rv=%d", sa.ID, sa.SPI, err, rep.Retval)
		}
	}

	// 7. SPD Policies
	for _, pol := range cfg.Policies {
		var act ipsec_types.IpsecSpdAction
		switch strings.ToLower(pol.Action) {
		case "protect":
			act = ipsec_types.IPSEC_API_SPD_ACTION_PROTECT
		case "bypass":
			act = ipsec_types.IPSEC_API_SPD_ACTION_BYPASS
		case "discard":
			act = ipsec_types.IPSEC_API_SPD_ACTION_DISCARD
		default:
			return fmt.Errorf("unknown policy action: %s", pol.Action)
		}
		ls, err := parseAddr(pol.LocalStart)
		if err != nil {
			return err
		}
		le, err := parseAddr(pol.LocalStop)
		if err != nil {
			return err
		}
		rs, err := parseAddr(pol.RemoteStart)
		if err != nil {
			return err
		}
		re, err := parseAddr(pol.RemoteStop)
		if err != nil {
			return err
		}
		lp1 := pol.LocalPort1
		if lp1 == 0 && pol.LocalPort0 == 0 {
			lp1 = 65535
		}
		rp1 := pol.RemotePort1
		if rp1 == 0 && pol.RemotePort0 == 0 {
			rp1 = 65535
		}
		rep := &ipsec.IpsecSpdEntryAddDelV2Reply{}
		if err := ch.SendRequest(&ipsec.IpsecSpdEntryAddDelV2{
			IsAdd: true,
			Entry: ipsec_types.IpsecSpdEntryV2{
				SpdID:              pol.SpdID,
				Priority:           pol.Priority,
				IsOutbound:         pol.Outbound,
				SaID:               pol.SaID,
				Policy:             act,
				Protocol:           pol.Protocol,
				LocalAddressStart:  ls,
				LocalAddressStop:   le,
				RemoteAddressStart: rs,
				RemoteAddressStop:  re,
				LocalPortStart:     pol.LocalPort0,
				LocalPortStop:      lp1,
				RemotePortStart:    pol.RemotePort0,
				RemotePortStop:     rp1,
			},
		}).ReceiveReply(rep); err != nil || rep.Retval != 0 {
			return fmt.Errorf("add policy spd=%d sa=%d: err=%v rv=%d", pol.SpdID, pol.SaID, err, rep.Retval)
		}
	}

	// 8. Route-based IPsec Tunnel Interfaces
	for _, t := range cfg.Tunnels {
		repItf := &ipsec.IpsecItfCreateReply{}
		if err := ch.SendRequest(&ipsec.IpsecItfCreate{
			Itf: ipsec.IpsecItf{UserInstance: t.Instance},
		}).ReceiveReply(repItf); err != nil || repItf.Retval != 0 {
			return fmt.Errorf("create ipsec%d: err=%v rv=%d", t.Instance, err, repItf.Retval)
		}
		swIdx := repItf.SwIfIndex
		repUp := &interfaces.SwInterfaceSetFlagsReply{}
		_ = ch.SendRequest(&interfaces.SwInterfaceSetFlags{
			SwIfIndex: swIdx,
			Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
		}).ReceiveReply(repUp)

		repProt := &ipsec.IpsecTunnelProtectUpdateReply{}
		if err := ch.SendRequest(&ipsec.IpsecTunnelProtectUpdate{
			Tunnel: ipsec.IpsecTunnelProtect{
				SwIfIndex: swIdx,
				SaOut:     t.SaOut,
				NSaIn:     uint8(len(t.SaIn)),
				SaIn:      t.SaIn,
			},
		}).ReceiveReply(repProt); err != nil || repProt.Retval != 0 {
			return fmt.Errorf("protect ipsec%d: err=%v rv=%d", t.Instance, err, repProt.Retval)
		}
		for _, r := range t.Routes {
			if err := addIPRoute(ch, r, "", swIdx, 0); err != nil {
				return err
			}
		}
	}

	// 9. Static Routes
	for _, r := range cfg.Routes {
		swIdx, ok := ifMap[r.Interface]
		if !ok {
			return fmt.Errorf("route interface %q not found", r.Interface)
		}
		if err := addIPRoute(ch, r.Prefix, r.NextHop, swIdx, r.TableID); err != nil {
			return err
		}
	}

	fmt.Printf("Applied config %s: %d interfaces, %d neighbors, %d SAs, %d policies, %d tunnels, %d routes\n",
		cfgPath, len(cfg.Interfaces), len(cfg.Neighbors), len(cfg.SAs), len(cfg.Policies), len(cfg.Tunnels), len(cfg.Routes))
	return nil
}

func addIPRoute(ch api.Channel, prefixStr, nextHopStr string, swIdx interface_types.InterfaceIndex, tableID uint32) error {
	pfx, err := ip_types.ParsePrefix(prefixStr)
	if err != nil {
		return fmt.Errorf("parse prefix %s: %w", prefixStr, err)
	}
	path := fib_types.FibPath{
		SwIfIndex: uint32(swIdx),
		TableID:   tableID,
		Weight:    1,
		Proto:     fib_types.FIB_API_PATH_NH_PROTO_IP4,
	}
	if nextHopStr != "" {
		nh, err := ip_types.ParseAddress(nextHopStr)
		if err != nil {
			return fmt.Errorf("parse nexthop %s: %w", nextHopStr, err)
		}
		path.Nh.Address = nh.Un
	}
	rep := &ip.IPRouteAddDelV2Reply{}
	if err := ch.SendRequest(&ip.IPRouteAddDelV2{
		IsAdd: true,
		Route: ip.IPRouteV2{
			TableID: tableID,
			Prefix:  pfx,
			NPaths:  1,
			Paths:   []fib_types.FibPath{path},
		},
	}).ReceiveReply(rep); err != nil || rep.Retval != 0 {
		return fmt.Errorf("add route %s: err=%v rv=%d", prefixStr, err, rep.Retval)
	}
	return nil
}

func cmdDump(asJSON bool) error {
	conn, ch, err := connectAPI()
	if err != nil {
		return err
	}
	defer conn.Disconnect()
	defer ch.Close()

	out := map[string]any{}
	var ifList []map[string]any
	reqIf := ch.SendMultiRequest(&interfaces.SwInterfaceDump{})
	for {
		m := &interfaces.SwInterfaceDetails{}
		stop, err := reqIf.ReceiveReply(m)
		if stop {
			break
		}
		if err != nil {
			return err
		}
		ifList = append(ifList, map[string]any{
			"sw_if_index": m.SwIfIndex,
			"name":        strings.TrimRight(m.InterfaceName, "\x00"),
			"admin_up":    (m.Flags & interface_types.IF_STATUS_API_FLAG_ADMIN_UP) != 0,
			"link_up":     (m.Flags & interface_types.IF_STATUS_API_FLAG_LINK_UP) != 0,
			"mtu":         m.Mtu,
		})
	}
	out["interfaces"] = ifList

	var saList []map[string]any
	reqSa := ch.SendMultiRequest(&ipsec.IpsecSaV5Dump{SaID: ^uint32(0)})
	for {
		m := &ipsec.IpsecSaV5Details{}
		stop, err := reqSa.ReceiveReply(m)
		if stop {
			break
		}
		if err != nil {
			return err
		}
		saList = append(saList, map[string]any{
			"sad_id":     m.Entry.SadID,
			"spi":        m.Entry.Spi,
			"crypto_alg": m.Entry.CryptoAlgorithm.String(),
			"integ_alg":  m.Entry.IntegrityAlgorithm.String(),
			"flags":      m.Entry.Flags.String(),
			"tunnel_src": m.Entry.Tunnel.Src.String(),
			"tunnel_dst": m.Entry.Tunnel.Dst.String(),
			"stat_index": m.StatIndex,
		})
	}
	out["sa_count"] = len(saList)
	out["sas"] = saList

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	data, err := yaml.Marshal(out)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}

func ipFromUint32(base uint32, offset uint32) string {
	v := base + offset
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
}

func ipToUint32(s string) uint32 {
	ip4 := net.ParseIP(s).To4()
	return uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3])
}

func cmdScaleApply(tunnels int, role, algo, wanIf, peerMac string, asyncCrypto bool, startID uint32) error {
	conn, err := govpp.Connect(flagAPISock)
	if err != nil {
		return err
	}
	defer conn.Disconnect()

	ch, err := conn.NewAPIChannel()
	if err != nil {
		return err
	}
	defer ch.Close()

	ifMap, _, err := getIfMap(ch)
	if err != nil {
		return err
	}
	wanIdx, ok := ifMap[wanIf]
	if !ok {
		return fmt.Errorf("wan interface %q not found", wanIf)
	}

	// Set async mode
	repAsync := &ipsec.IpsecSetAsyncModeReply{}
	if err := ch.SendRequest(&ipsec.IpsecSetAsyncMode{AsyncEnable: asyncCrypto}).ReceiveReply(repAsync); err != nil || repAsync.Retval != 0 {
		return fmt.Errorf("set async mode: err=%v rv=%d", err, repAsync.Retval)
	}

	// 32 non-overlapping outer tunnel IP pairs (100.64.0.1..32 <-> 100.65.0.1..32)
	// so every local /32 is cleanly accepted on wan0 and spreads ESP across all RX queues.
	tunnelPairs := make([][2]string, 32)
	for k := 0; k < 32; k++ {
		tunnelPairs[k] = [2]string{
			fmt.Sprintf("100.64.0.%d", k+1),
			fmt.Sprintf("100.65.0.%d", k+1),
		}
	}
	var remoteInnerBase uint32
	isRoleA := strings.ToUpper(role) == "A"
	if isRoleA {
		remoteInnerBase = ipToUint32("20.0.0.1")
	} else {
		remoteInnerBase = ipToUint32("10.0.0.1")
	}

	for _, pair := range tunnelPairs {
		localOuter := pair[0]
		if !isRoleA {
			localOuter = pair[1]
		}
		pfx, err := ip_types.ParseAddressWithPrefix(localOuter + "/32")
		if err != nil {
			return err
		}
		repA := &interfaces.SwInterfaceAddDelAddressReply{}
		if err := ch.SendRequest(&interfaces.SwInterfaceAddDelAddress{
			SwIfIndex: wanIdx,
			IsAdd:     true,
			Prefix:    pfx,
		}).ReceiveReply(repA); err != nil || repA.Retval != 0 {
			return fmt.Errorf("add local outer %s/32: err=%v rv=%d", localOuter, err, repA.Retval)
		}
	}

	peerWanIP := "192.168.1.251"
	remoteOuterNet := "100.65.0.0/16"
	if !isRoleA {
		peerWanIP = "192.168.1.250"
		remoteOuterNet = "100.64.0.0/16"
	}
	if peerMac != "" {
		mac, err := ethernet_types.ParseMacAddress(peerMac)
		if err != nil {
			return err
		}
		addr, _ := parseAddr(peerWanIP)
		repN := &ip_neighbor.IPNeighborAddDelReply{}
		_ = ch.SendRequest(&ip_neighbor.IPNeighborAddDel{
			IsAdd: true,
			Neighbor: ip_neighbor.IPNeighbor{
				SwIfIndex:  wanIdx,
				Flags:      ip_neighbor.IP_API_NEIGHBOR_FLAG_STATIC,
				MacAddress: mac,
				IPAddress:  addr,
			},
		}).ReceiveReply(repN)
	}
	if err := addIPRoute(ch, remoteOuterNet, peerWanIP, wanIdx, 0); err != nil {
		return err
	}

	// Algorithm keys
	var cryptoKey, integAlg, integKey string
	var salt uint32
	switch algo {
	case "aes-gcm-256":
		cryptoKey = "1112131421222324313233344142434451525354616263647172737481828384"
		salt = 0xdeadbeef
	case "aes-gcm-128":
		cryptoKey = "11121314212223243132333441424344"
		salt = 0xdeadbeef
	case "aes-cbc-128-sha256":
		algo = "aes-cbc-128"
		cryptoKey = "11121314212223243132333441424344"
		integAlg = "sha-256-128"
		integKey = "a1a2a3a4b1b2b3b4c1c2c3c4d1d2d3d4e1e2e3e4f1f2f3f40102030411121314"
	case "sm4-gcm-128", "sm4-gcm":
		algo = "sm4-gcm-128"
		cryptoKey = "11121314212223243132333441424344"
		salt = 0xdeadbeef
	case "sm4-cbc-128-sm3", "sm4-cbc-sm3":
		algo = "sm4-cbc-128"
		cryptoKey = "11121314212223243132333441424344"
		integAlg = "sm3-128"
		integKey = "a1a2a3a4b1b2b3b4c1c2c3c4d1d2d3d4e1e2e3e4f1f2f3f40102030411121314"
	case "sm4-cbc-128-sm3-96":
		algo = "sm4-cbc-128"
		cryptoKey = "11121314212223243132333441424344"
		integAlg = "sm3-96"
		integKey = "a1a2a3a4b1b2b3b4c1c2c3c4d1d2d3d4e1e2e3e4f1f2f3f40102030411121314"
	default:
		return fmt.Errorf("unsupported scale algo: %s", algo)
	}

	// Use GoVPP Stream for high-speed pipelined provisioning!
	ctx := context.Background()
	stream, err := conn.NewStream(ctx, core.WithRequestSize(1024), core.WithReplySize(1024))
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	t0 := time.Now()
	const batch = 64
	swIfIndices := make([]interface_types.InterfaceIndex, tunnels)

	// Step 1: Pipelined SA creation (2*tunnels SAs)
	tSA := time.Now()
	for base := 0; base < tunnels; base += batch {
		end := base + batch
		if end > tunnels {
			end = tunnels
		}
		nSent := 0
		for i := base; i < end; i++ {
			oddSPI := startID + uint32(2*i)
			evenSPI := startID + uint32(2*i+1)
			pair := tunnelPairs[i%len(tunnelPairs)]
			var outSPI, inSPI uint32
			var localOuter, remoteOuter string
			if isRoleA {
				outSPI, inSPI = oddSPI, evenSPI
				localOuter, remoteOuter = pair[0], pair[1]
			} else {
				outSPI, inSPI = evenSPI, oddSPI
				localOuter, remoteOuter = pair[1], pair[0]
			}
			outE, err := buildSadEntry(SAConfig{
				ID: outSPI, SPI: outSPI, CryptoAlg: algo, CryptoKey: cryptoKey,
				IntegAlg: integAlg, IntegKey: integKey, Salt: salt,
				TunnelSrc: localOuter, TunnelDst: remoteOuter, Inbound: false, Async: asyncCrypto,
			})
			if err != nil {
				return err
			}
			inE, err := buildSadEntry(SAConfig{
				ID: inSPI, SPI: inSPI, CryptoAlg: algo, CryptoKey: cryptoKey,
				IntegAlg: integAlg, IntegKey: integKey, Salt: salt,
				TunnelSrc: remoteOuter, TunnelDst: localOuter, Inbound: true, Async: asyncCrypto,
			})
			if err != nil {
				return err
			}
			if err := stream.SendMsg(&ipsec.IpsecSadEntryAddV2{Entry: outE}); err != nil {
				return err
			}
			if err := stream.SendMsg(&ipsec.IpsecSadEntryAddV2{Entry: inE}); err != nil {
				return err
			}
			nSent += 2
		}
		for k := 0; k < nSent; k++ {
			msg, err := stream.RecvMsg()
			if err != nil {
				return err
			}
			rep := msg.(*ipsec.IpsecSadEntryAddV2Reply)
			if rep.Retval != 0 {
				return fmt.Errorf("SA add failed rv=%d", rep.Retval)
			}
		}
	}
	saDur := time.Since(tSA)

	// Step 2: Pipelined ipsec_itf creation
	tItf := time.Now()
	for base := 0; base < tunnels; base += batch {
		end := base + batch
		if end > tunnels {
			end = tunnels
		}
		for i := base; i < end; i++ {
			if err := stream.SendMsg(&ipsec.IpsecItfCreate{
				Itf: ipsec.IpsecItf{UserInstance: uint32(i)},
			}); err != nil {
				return err
			}
		}
		for i := base; i < end; i++ {
			msg, err := stream.RecvMsg()
			if err != nil {
				return err
			}
			rep := msg.(*ipsec.IpsecItfCreateReply)
			if rep.Retval != 0 {
				return fmt.Errorf("ipsec_itf create %d failed rv=%d", i, rep.Retval)
			}
			swIfIndices[i] = rep.SwIfIndex
		}
	}
	itfDur := time.Since(tItf)

	// Step 3: Pipelined admin-up + tunnel protect + /32 route per tunnel
	tProt := time.Now()
	for base := 0; base < tunnels; base += batch {
		end := base + batch
		if end > tunnels {
			end = tunnels
		}
		for i := base; i < end; i++ {
			oddSPI := startID + uint32(2*i)
			evenSPI := startID + uint32(2*i+1)
			var outSPI, inSPI uint32
			if isRoleA {
				outSPI, inSPI = oddSPI, evenSPI
			} else {
				outSPI, inSPI = evenSPI, oddSPI
			}
			swIdx := swIfIndices[i]
			if err := stream.SendMsg(&interfaces.SwInterfaceSetUnnumbered{
				SwIfIndex:           wanIdx,
				UnnumberedSwIfIndex: swIdx,
				IsAdd:               true,
			}); err != nil {
				return err
			}
			if err := stream.SendMsg(&interfaces.SwInterfaceSetFlags{
				SwIfIndex: swIdx,
				Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
			}); err != nil {
				return err
			}
			if err := stream.SendMsg(&ipsec.IpsecTunnelProtectUpdate{
				Tunnel: ipsec.IpsecTunnelProtect{
					SwIfIndex: swIdx,
					SaOut:     outSPI,
					NSaIn:     1,
					SaIn:      []uint32{inSPI},
				},
			}); err != nil {
				return err
			}
			dstIP := ipFromUint32(remoteInnerBase, uint32(i))
			pfx, _ := ip_types.ParsePrefix(dstIP + "/32")
			if err := stream.SendMsg(&ip.IPRouteAddDelV2{
				IsAdd: true,
				Route: ip.IPRouteV2{
					Prefix: pfx,
					NPaths: 1,
					Paths: []fib_types.FibPath{{
						SwIfIndex: uint32(swIdx),
						Weight:    1,
						Proto:     fib_types.FIB_API_PATH_NH_PROTO_IP4,
					}},
				},
			}); err != nil {
				return err
			}
		}
		for i := base; i < end; i++ {
			for step := 0; step < 4; step++ {
				msg, err := stream.RecvMsg()
				if err != nil {
					return err
				}
				switch r := msg.(type) {
				case *interfaces.SwInterfaceSetUnnumberedReply:
					if r.Retval != 0 {
						return fmt.Errorf("if unnumbered failed rv=%d", r.Retval)
					}
				case *interfaces.SwInterfaceSetFlagsReply:
					if r.Retval != 0 {
						return fmt.Errorf("if up failed rv=%d", r.Retval)
					}
				case *ipsec.IpsecTunnelProtectUpdateReply:
					if r.Retval != 0 {
						return fmt.Errorf("tunnel protect failed rv=%d", r.Retval)
					}
				case *ip.IPRouteAddDelV2Reply:
					if r.Retval != 0 {
						return fmt.Errorf("route add failed rv=%d", r.Retval)
					}
				}
			}
		}
	}
	protDur := time.Since(tProt)
	totalDur := time.Since(t0)

	fmt.Printf("SCALE-APPLY DONE: tunnels=%d (SAs=%d) role=%s algo=%s async=%v\n",
		tunnels, tunnels*2, role, algo, asyncCrypto)
	fmt.Printf("  SA add:      %v (%.0f SAs/s)\n", saDur.Round(time.Millisecond), float64(tunnels*2)/saDur.Seconds())
	fmt.Printf("  Itf create:  %v (%.0f itf/s)\n", itfDur.Round(time.Millisecond), float64(tunnels)/itfDur.Seconds())
	fmt.Printf("  Protect+Rt:  %v (%.0f tnl/s)\n", protDur.Round(time.Millisecond), float64(tunnels)/protDur.Seconds())
	fmt.Printf("  Total:       %v (%.0f tunnels/s)\n", totalDur.Round(time.Millisecond), float64(tunnels)/totalDur.Seconds())
	return nil
}

func cmdStats(interval time.Duration, count int, asJSON bool) error {
	sc := statsclient.NewStatsClient(flagStatsSock)
	c, err := core.ConnectStats(sc)
	if err != nil {
		return fmt.Errorf("connect VPP stats %s: %w", flagStatsSock, err)
	}
	defer c.Disconnect()

	var prevIf map[string]api.InterfaceCounters
	var prevTime time.Time

	for iter := 0; count == 0 || iter < count; iter++ {
		if iter > 0 {
			time.Sleep(interval)
		}
		now := time.Now()
		ifStats := &api.InterfaceStats{}
		if err := c.GetInterfaceStats(ifStats); err != nil {
			return err
		}
		errStats := &api.ErrorStats{}
		_ = c.GetErrorStats(errStats)
		memStats := &api.MemoryStats{}
		_ = c.GetMemoryStats(memStats)

		curIf := make(map[string]api.InterfaceCounters)
		ifReport := make([]map[string]any, 0)
		for _, ic := range ifStats.Interfaces {
			curIf[ic.InterfaceName] = ic
			if strings.HasPrefix(ic.InterfaceName, "ipsec") || ic.InterfaceName == "local0" {
				continue
			}
			entry := map[string]any{
				"name":       ic.InterfaceName,
				"rx_packets": ic.Rx.Packets,
				"rx_bytes":   ic.Rx.Bytes,
				"tx_packets": ic.Tx.Packets,
				"tx_bytes":   ic.Tx.Bytes,
				"drops":      ic.Drops,
				"rx_miss":    ic.RxMiss,
				"rx_no_buf":  ic.RxNoBuf,
			}
			if prev, ok := prevIf[ic.InterfaceName]; ok {
				dt := now.Sub(prevTime).Seconds()
				if dt > 0 {
					entry["rx_gbps"] = float64(ic.Rx.Bytes-prev.Rx.Bytes) * 8.0 / (dt * 1e9)
					entry["tx_gbps"] = float64(ic.Tx.Bytes-prev.Tx.Bytes) * 8.0 / (dt * 1e9)
					entry["rx_mpps"] = float64(ic.Rx.Packets-prev.Rx.Packets) / (dt * 1e6)
					entry["tx_mpps"] = float64(ic.Tx.Packets-prev.Tx.Packets) / (dt * 1e6)
				}
			}
			ifReport = append(ifReport, entry)
		}

		cryptoErrs := make(map[string]uint64)
		for _, ec := range errStats.Errors {
			var sum uint64
			for _, v := range ec.Values {
				sum += v
			}
			if sum == 0 {
				continue
			}
			if strings.Contains(ec.CounterName, "cryptodev") ||
				strings.Contains(ec.CounterName, "esp4") ||
				strings.Contains(ec.CounterName, "ipsec4") {
				cryptoErrs[ec.CounterName] = sum
			}
		}

		snap := map[string]any{
			"timestamp":  now.Format(time.RFC3339),
			"interfaces": ifReport,
			"ipsec_errs": cryptoErrs,
		}
		if len(memStats.Main) > 0 {
			snap["main_heap_used_mb"] = float64(memStats.Main[0].Used) / (1024 * 1024)
			snap["main_heap_total_mb"] = float64(memStats.Main[0].Total) / (1024 * 1024)
		}

		if asJSON {
			b, _ := json.Marshal(snap)
			fmt.Println(string(b))
		} else {
			fmt.Printf("\n[%s] MainHeap: %.1f / %.1f MB\n",
				now.Format("15:04:05"),
				snap["main_heap_used_mb"], snap["main_heap_total_mb"])
			for _, r := range ifReport {
				rxG, _ := r["rx_gbps"].(float64)
				txG, _ := r["tx_gbps"].(float64)
				fmt.Printf("  %-8s rx=%12d (%5.2f Gbps) tx=%12d (%5.2f Gbps) drops=%d rx_miss=%d\n",
					r["name"], r["rx_packets"], rxG, r["tx_packets"], txG, r["drops"], r["rx_miss"])
			}
			if len(cryptoErrs) > 0 {
				fmt.Println("  IPsec/Cryptodev counters:")
				for k, v := range cryptoErrs {
					fmt.Printf("    %-48s %d\n", k, v)
				}
			}
		}

		prevIf = curIf
		prevTime = now
	}
	return nil
}

func main() {
	log.SetOutput(io.Discard)
	root := &cobra.Command{
		Use:   "vpp-ipsec-ctl",
		Short: "GoVPP IPsec Gateway Controller, Scale Provisioner & Stats Monitor (M88STAR5)",
	}
	root.PersistentFlags().StringVar(&flagAPISock, "api-sock", socketclient.DefaultSocketName, "VPP Binary API socket path")
	root.PersistentFlags().StringVar(&flagStatsSock, "stats-sock", statsclient.DefaultSocketName, "VPP Stats Segment socket path")

	var cfgFile string
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply declarative YAML gateway configuration to VPP",
		RunE:  func(cmd *cobra.Command, args []string) error { return cmdApply(cfgFile) },
	}
	applyCmd.Flags().StringVarP(&cfgFile, "file", "f", "", "YAML config file path")
	_ = applyCmd.MarkFlagRequired("file")

	var dumpJSON bool
	dumpCmd := &cobra.Command{
		Use:   "dump",
		Short: "Dump live VPP interfaces and IPsec SAs (YAML/JSON)",
		RunE:  func(cmd *cobra.Command, args []string) error { return cmdDump(dumpJSON) },
	}
	dumpCmd.Flags().BoolVar(&dumpJSON, "json", false, "Output JSON instead of YAML")

	var scaleTunnels int
	var scaleRole, scaleAlgo, scaleWanIf, scalePeerMac string
	var scaleAsync bool
	var scaleStartID uint32
	scaleCmd := &cobra.Command{
		Use:   "scale-apply",
		Short: "Batch-provision N concurrent IPsec tunnels (ipsec_itf + SAs + routes) via GoVPP stream",
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmdScaleApply(scaleTunnels, scaleRole, scaleAlgo, scaleWanIf, scalePeerMac, scaleAsync, scaleStartID)
		},
	}
	scaleCmd.Flags().IntVar(&scaleTunnels, "tunnels", 1000, "Number of bidirectional IPsec tunnels")
	scaleCmd.Flags().StringVar(&scaleRole, "role", "A", "Gateway role: A (m97) or B (m68)")
	scaleCmd.Flags().StringVar(&scaleAlgo, "algo", "aes-gcm-256", "Algorithm: aes-gcm-256 | aes-gcm-128 | aes-cbc-128-sha256")
	scaleCmd.Flags().StringVar(&scaleWanIf, "wan", "wan0", "WAN interface name")
	scaleCmd.Flags().StringVar(&scalePeerMac, "peer-mac", "", "Peer WAN MAC address")
	scaleCmd.Flags().BoolVar(&scaleAsync, "async", true, "Enable M88STAR5 async crypto offload")
	scaleCmd.Flags().Uint32Var(&scaleStartID, "start-id", 1001, "Starting SA ID / SPI")

	var statsInterval time.Duration
	var statsCount int
	var statsJSON bool
	statsCmd := &cobra.Command{
		Use:   "stats",
		Short: "Monitor real-time interface throughput, IPsec/cryptodev counters and heap via VPP Stats Segment",
		RunE:  func(cmd *cobra.Command, args []string) error { return cmdStats(statsInterval, statsCount, statsJSON) },
	}
	statsCmd.Flags().DurationVar(&statsInterval, "interval", 2*time.Second, "Polling interval")
	statsCmd.Flags().IntVar(&statsCount, "count", 1, "Number of samples (0 = infinite)")
	statsCmd.Flags().BoolVar(&statsJSON, "json", false, "Output JSON lines")

	root.AddCommand(applyCmd, dumpCmd, scaleCmd, statsCmd)
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
