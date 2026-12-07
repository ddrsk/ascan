package fingerprint

import (
	"crypto/md5" //nolint:gosec
	"encoding/base64"
	"fmt"
)

// FaviconHashes favicon 双 hash（mmh3 + MD5）
// mmh3 为 base64 编码后计算的 MurmurHash3 32 位有符号整数（Shodan/FOFA 风格）
type FaviconHashes struct {
	MMH3 string
	MD5  string
}

// CalculateFaviconHashes 计算 favicon 数据的两类 hash
func CalculateFaviconHashes(data []byte) FaviconHashes {
	if len(data) == 0 {
		return FaviconHashes{}
	}
	b64 := base64.StdEncoding.EncodeToString(data)
	mmh3 := MMH3Hash32([]byte(b64))
	sum := md5.Sum(data) //nolint:gosec
	return FaviconHashes{
		MMH3: fmt.Sprintf("%d", mmh3),
		MD5:  fmt.Sprintf("%x", sum),
	}
}

// MMH3Hash32 计算 MurmurHash3 x86_32（返回有符号 int32，与 Shodan 一致）
func MMH3Hash32(data []byte) int32 {
	const (
		c1   uint32 = 0xcc9e2d51
		c2   uint32 = 0x1b873593
		seed uint32 = 0
	)

	length := len(data)
	nblocks := length / 4
	h1 := seed

	for i := 0; i < nblocks; i++ {
		k1 := uint32(data[i*4]) | uint32(data[i*4+1])<<8 |
			uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24

		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2

		h1 ^= k1
		h1 = (h1 << 13) | (h1 >> 19)
		h1 = h1*5 + 0xe6546b64
	}

	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
	}

	h1 ^= uint32(length)
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16

	return int32(h1)
}