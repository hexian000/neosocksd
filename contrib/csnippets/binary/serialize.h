/* csnippets (c) 2019-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#ifndef BINARY_SERIALIZE_H
#define BINARY_SERIALIZE_H

/**
 * @file serialize.h
 * @brief Primitive type serializer.
 * @details Each function reads or writes a fixed-width unsigned integer to or
 * from a raw byte buffer in a defined byte order: the unsuffixed functions use
 * big-endian, the _le variants little-endian. Each unsigned char holds one
 * octet. Reads take its low eight bits and writes store a value from 0 to 255.
 */

#include <stdint.h>

static inline uint_fast8_t read_uint8(const void *restrict p)
{
	const unsigned char *b = p;
	return b[0] & 0xffu;
}

static inline void write_uint8(void *restrict p, uint_fast8_t v)
{
	unsigned char *b = p;
	b[0] = (unsigned char)(v & 0xffu);
}

static inline uint_fast16_t read_uint16(const void *restrict p)
{
	const unsigned char *b = p;
	return ((unsigned int)read_uint8(b) << 8u) | read_uint8(b + 1);
}

static inline uint_fast16_t read_uint16_le(const void *restrict p)
{
	const unsigned char *b = p;
	return ((unsigned int)read_uint8(b + 1) << 8u) | read_uint8(b);
}

static inline void write_uint16(void *restrict p, uint_fast16_t v)
{
	unsigned char *b = p;
	write_uint8(b, (uint_fast8_t)(v >> 8u));
	write_uint8(b + 1, (uint_fast8_t)v);
}

static inline void write_uint16_le(void *restrict p, uint_fast16_t v)
{
	unsigned char *b = p;
	write_uint8(b, (uint_fast8_t)v);
	write_uint8(b + 1, (uint_fast8_t)(v >> 8u));
}

static inline uint_fast32_t read_uint32(const void *restrict p)
{
	const unsigned char *b = p;
	return ((unsigned long)read_uint16(b) << 16u) | read_uint16(b + 2);
}

static inline uint_fast32_t read_uint32_le(const void *restrict p)
{
	const unsigned char *b = p;
	return ((unsigned long)read_uint16_le(b + 2) << 16u) |
	       read_uint16_le(b);
}

static inline void write_uint32(void *restrict p, uint_fast32_t v)
{
	unsigned char *b = p;
	write_uint16(b, (uint_fast16_t)(v >> 16u));
	write_uint16(b + 2, (uint_fast16_t)v);
}

static inline void write_uint32_le(void *restrict p, uint_fast32_t v)
{
	unsigned char *b = p;
	write_uint16_le(b, (uint_fast16_t)v);
	write_uint16_le(b + 2, (uint_fast16_t)(v >> 16u));
}

static inline uint_fast64_t read_uint64(const void *restrict p)
{
	const unsigned char *b = p;
	return ((unsigned long long)read_uint32(b) << 32u) | read_uint32(b + 4);
}

static inline uint_fast64_t read_uint64_le(const void *restrict p)
{
	const unsigned char *b = p;
	return ((unsigned long long)read_uint32_le(b + 4) << 32u) |
	       read_uint32_le(b);
}

static inline void write_uint64(void *restrict p, uint_fast64_t v)
{
	unsigned char *b = p;
	write_uint32(b, (uint_fast32_t)(v >> 32u));
	write_uint32(b + 4, (uint_fast32_t)v);
}

static inline void write_uint64_le(void *restrict p, uint_fast64_t v)
{
	unsigned char *b = p;
	write_uint32_le(b, (uint_fast32_t)v);
	write_uint32_le(b + 4, (uint_fast32_t)(v >> 32u));
}

#endif /* BINARY_SERIALIZE_H */
