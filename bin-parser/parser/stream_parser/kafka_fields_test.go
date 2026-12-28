package stream_parser

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func kafkaTestBE16(v int16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(v))
	return b[:]
}

func kafkaTestBE32(v int32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(v))
	return b[:]
}

func kafkaTestFrame(payload []byte) []byte {
	return append(kafkaTestBE32(int32(len(payload))), payload...)
}

func TestKafkaFieldsApiVersionsRequest(t *testing.T) {
	payload := append(kafkaTestBE16(18), kafkaTestBE16(0)...)
	payload = append(payload, kafkaTestBE32(7)...)
	payload = append(payload, 0xff, 0xff)
	wire := kafkaTestFrame(payload)
	_, info, err := decodeKafkaFields(wire, "request")
	require.NoError(t, err)
	require.Equal(t, "ApiVersions", info["API Name"])
	require.Equal(t, int32(7), info["Correlation ID"])
	_, _, err = decodeKafkaFields(wire[:6], "request")
	require.Error(t, err)
	_, _, err = decodeKafkaFields(kafkaTestFrame(append(kafkaTestBE16(99), kafkaTestBE16(0)...)), "request")
	require.Error(t, err)
}

func TestKafkaParseResponseBodyApiVersions(t *testing.T) {
	body := kafkaTestBE16(0)
	body = append(body, kafkaTestBE32(1)...)
	body = append(body, kafkaTestBE16(18)...)
	body = append(body, kafkaTestBE16(0)...)
	body = append(body, kafkaTestBE16(2)...)
	info, err := ParseKafkaResponseBody(18, body)
	require.NoError(t, err)
	require.Equal(t, int16(0), info["Error Code"])
	require.Equal(t, []int16{18}, info["API Keys"])
}

func TestKafkaFieldsApiVersionsV0LegacyLibrdkafkaZeroTail(t *testing.T) {
	header := func(api, ver int16, client string, tail []byte) []byte {
		p := append(kafkaTestBE16(api), kafkaTestBE16(ver)...)
		p = append(p, kafkaTestBE32(1)...)
		p = append(p, kafkaTestBE16(int16(len(client)))...)
		p = append(p, []byte(client)...)
		p = append(p, tail...)
		return kafkaTestFrame(p)
	}

	fields, info, err := decodeKafkaFields(header(18, 0, "rdkafka", []byte{0, 0, 0, 0}), "request")
	require.NoError(t, err)
	require.Equal(t, "ApiVersions", info["API Name"])
	require.Equal(t, "rdkafka", info["Client ID"])
	require.Equal(t, "Legacy Client Software Padding", fields[len(fields)-1].Name)

	for name, bad := range map[string][]byte{
		"non-zero-4b": header(18, 0, "rdkafka", []byte{0, 0, 0, 1}),
		"short-2b":    header(18, 0, "rdkafka", []byte{0, 0}),
		"long-6b":     header(18, 0, "rdkafka", []byte{0, 0, 0, 0, 0, 0}),
		"v1-zero-4b":  header(18, 1, "rdkafka", []byte{0, 0, 0, 0}),
		"v2-zero-4b":  header(18, 2, "rdkafka", []byte{0, 0, 0, 0}),
	} {
		_, _, err := decodeKafkaFields(bad, "request")
		require.ErrorContains(t, err, "kafka-fields: trailing bytes", name)
	}
}
