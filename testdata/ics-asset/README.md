# ICS device identity captures

Industrial devices announce or answer who they are: BACnet I-Am and Device
object properties, Modbus Read Device Identification (FC 43 / MEI 14),
EtherNet/IP ListIdentity and S7comm Read SZL. Shark projects these answers
into Session fields for asset inventories.

The files live in
`bin-parser/testdata/corpus-batches/validation-ics-asset-20261218.zip`
and are read through `internal/trafficfixture` under this directory's path.
S7 SZL answers come from the existing nDPI `ndpi-s7comm.pcap`.

| File | Source |
| --- | --- |
| `bacnet-device-identity.pcap` | Frames 1-160 of `testing/traces/bacnet_example.pcap` from [cisagov/icsnpp-bacnet](https://github.com/cisagov/icsnpp-bacnet): I-Am from eight devices and ReadProperty answers for object-name, model-name, firmware-revision, application-software-version and location. |
| `enip-list-identity-tcp.pcap` | Frames 368-375 of `testing/traces/enip_cip_example.pcap` from [cisagov/icsnpp-enip](https://github.com/cisagov/icsnpp-enip): one ListIdentity exchange with a 1756-ENBT/A over TCP 44818. The original records count a 4-byte Ethernet FCS that was never captured; their original length is set to the captured length. |
| `enip-list-identity-udp.pcap` | The same ListIdentity request and response carried as UDP 44818 discovery. |
| `modbus-device-id.pcap` | The FC 43/14 request and response of frames 92 and 94 of `testing/traces/modbus_example.pcap` from [cisagov/icsnpp-modbus](https://github.com/cisagov/icsnpp-modbus), in a TCP connection of their own. This isolates FC 43 as the first function on the connection. |
| `modbus-functions.pcap` | The [original 100-frame capture](https://github.com/cisagov/icsnpp-modbus/blob/6dd3dab173169e454a73925d0426d3c019104852/testing/traces/modbus_example.pcap). Stream 0 carries 23 exchanges including FC 7 (frames 44/46), opaque FC 20/21 (64–70) and FC 43 (92/94). Stream 1 carries an FC 3 exception (99/100). |
| `ics-asset-captures.go` | Writes the two re-carried captures from the copied payloads. |
| `LICENSE-icsnpp.txt` | BSD 3-Clause license of the three icsnpp repositories. |

Expected field values in `core_protocol_contract_test.go` are TShark 4.4.19
answers; the parser under test did not produce them. BACnet messages behind a
router (NPDU with SNET or DNET) are pinned in `pcaputil/protocol_bacnet_contract_test.go`
on frames copied from `testing/traces/bacnet_services.pcap` of the same
icsnpp-bacnet repository.

BBMD traffic (Forwarded-NPDU, Distribute-Broadcast-To-Network, foreign
device registration, BDT/FDT and BVLC-Result) is pinned in
`pcaputil/protocol_bacnet_contract_bvlc_test.go` on frames copied from the MIT-licensed
captures of [kargs-net/kargs-net.github.io](https://github.com/kargs-net/kargs-net.github.io)
and `bacnet_error_reject_abort.pcap` of icsnpp-bacnet, with TShark 4.4.2
answers.

BACnet/IPv6 (Annex U, BVLC type 0x82) is pinned in
`pcaputil/protocol_bacnet_contract_bvlc6_test.go`. No public capture of real BACnet/IPv6
traffic was found, so its frames are built from Annex U and checked against
TShark 4.4.19.
