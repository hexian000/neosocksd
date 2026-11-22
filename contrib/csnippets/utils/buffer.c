/* csnippets (c) 2019-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#include "buffer.h"

#include "strings/internal.h"
#include "strings/string.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static size_t
maximal_suffix(const char *pattern, size_t len, bool reverse, size_t *period)
{
	/* Keep the suffix's start instead of the index just before it, so the
	 * initial candidate needs no negative index. */
	size_t split = 0, candidate = 0, offset = 1;
	*period = 1;
	while (offset < len - candidate) {
		const int cmp =
			memcmp(pattern + candidate + offset,
			       pattern + split + offset - 1, 1);
		if (cmp == 0) {
			if (offset == *period) {
				candidate += *period;
				offset = 1;
			} else {
				offset++;
			}
		} else if ((cmp < 0) != reverse) {
			candidate += offset;
			offset = 1;
			*period = candidate + 1 - split;
		} else {
			split = candidate + 1;
			candidate = split;
			offset = *period = 1;
		}
	}
	return split;
}

struct buf_search buf_search_init(const char *pattern, size_t len)
{
	struct buf_search search = { .pattern = pattern, .len = len };
	size_t period;
	search.split = maximal_suffix(pattern, len, false, &search.period);
	const size_t other = maximal_suffix(pattern, len, true, &period);
	if (other > search.split) {
		search.split = other;
		search.period = period;
	}
	if (memcmp(pattern, pattern + search.period, search.split) == 0) {
		search.memory = len - search.period;
	} else {
		const size_t left = search.split;
		const size_t right = len - search.split + 1;
		search.period = left > right ? left : right;
	}
	return search;
}

size_t
buf_search_find(const struct buf_search *search, const char *data, size_t len)
{
	if (search->len > len) {
		return SIZE_MAX;
	}
	size_t pos = 0, memory = 0;
	while (pos <= len - search->len) {
		size_t i = search->split > memory ? search->split : memory;
		while (i < search->len &&
		       memcmp(search->pattern + i, data + pos + i, 1) == 0) {
			i++;
		}
		if (i < search->len) {
			pos += i - search->split + 1;
			memory = 0;
			continue;
		}
		i = search->split;
		while (i > memory && memcmp(search->pattern + i - 1,
					    data + pos + i - 1, 1) == 0) {
			i--;
		}
		if (i <= memory) {
			return pos;
		}
		pos += search->period;
		memory = search->memory;
	}
	return SIZE_MAX;
}

size_t
buf_find(const void *data, size_t len, const void *needle, size_t needle_len)
{
	if (needle_len == 0) {
		return 0;
	}
	if (needle_len > len) {
		return SIZE_MAX;
	}
	const struct buf_search search = buf_search_init(needle, needle_len);
	return buf_search_find(&search, data, len);
}

/* u8vsnprintf reports the required byte count, which advances len directly
 * when the output fits. On truncation the engine drops whole codepoints
 * rather than splitting one, so strlen measures the stored prefix. An embedded
 * NUL from %c makes that count stop early -- an accepted fixed-buffer limitation. */
int buf_vappendf(
	const size_t cap, size_t *restrict len, unsigned char *restrict data,
	const char *restrict format, va_list args)
{
	const size_t maxlen = cap - *len;
	char *restrict s = (char *)(data + *len);
	/* Even when the buffer is full (maxlen == 0) u8vsnprintf writes
	 * nothing but still returns the would-be length, so the caller can
	 * detect the truncation -- do not short-circuit to 0. */
	const int ret = u8vsnprintf(s, maxlen, format, args);
	if (maxlen == 0) {
		return ret;
	}
	if (ret < 0) {
		/* the length is unrepresentable, so nothing is appended;
		 * discard the stored prefix by terminating at len */
		*s = '\0';
		return ret;
	}
	if (ret > 0) {
		if ((size_t)ret < maxlen) {
			*len += (size_t)ret;
		} else {
			*len += strlen(s);
		}
	}
	return ret;
}

int buf_appendf(
	const size_t cap, size_t *restrict len, unsigned char *restrict data,
	const char *restrict format, ...)
{
	va_list args;
	va_start(args, format);
	const int ret = buf_vappendf(cap, len, data, format, args);
	va_end(args);
	return ret;
}

/**
 * Growth strategy:
 * - Below 256 bytes: jump to 256.
 * - Below 4096 bytes: double the current capacity.
 * - 4096 and above: grow by cap/4 + 3*4096/4 to moderate fragmentation.
 */
struct vbuffer *vbuf_grow(struct vbuffer *vbuf, const size_t want)
{
	const size_t maxcap = SIZE_MAX - sizeof(struct vbuffer) - 1;
	size_t cap = 0, len = 0;
	if (vbuf != NULL) {
		cap = vbuf->cap;
		len = vbuf->len;
	}
	if (want <= cap || cap >= maxcap || want > maxcap) {
		return vbuf;
	}
	const size_t threshold1 = 256;
	const size_t threshold2 = 4096;
	do {
		size_t grow;
		if (cap < threshold1) {
			grow = threshold1;
		} else if (cap < threshold2) {
			grow = cap;
		} else {
			grow = cap / 4 + 3 * threshold2 / 4;
		}
		if (grow > maxcap || cap >= maxcap - grow) {
			/* overflow */
			cap = want;
			break;
		}
		cap += grow;
	} while (cap < want);

	/* reserve 1 extra byte for null terminator */
	struct vbuffer *newbuf =
		realloc(vbuf, sizeof(struct vbuffer) + cap + 1);
	if (newbuf == NULL) {
		/* retry with minimal required capacity */
		cap = want;
		newbuf = realloc(vbuf, sizeof(struct vbuffer) + cap + 1);
		if (newbuf == NULL) {
			return vbuf;
		}
	}
	newbuf->cap = cap;
	newbuf->len = len; /* initialize the new buffer */
	/* an allocating grow starts from uninitialized memory, so write the
	 * reserved NUL here as vbuf_alloc does */
	newbuf->data[len] = '\0';
	return newbuf;
}

struct vbuffer *
vbuf_append(struct vbuffer *restrict vbuf, const void *restrict data, size_t n)
{
	if (n == 0) {
		return vbuf;
	}
	if (vbuf == NULL || vbuf->cap == vbuf->len) {
		/* allocation failure occurred, skip */
		return vbuf;
	}
	/* 1 extra byte is reserved for detecting allocation failures */
	if (n < SIZE_MAX - vbuf->len - 1) {
		const size_t want = vbuf->len + n + 1;
		vbuf = vbuf_grow(vbuf, want);
	}
	/* when failed, append as much as possible */
	if (n > vbuf->cap - vbuf->len) {
		n = vbuf->cap - vbuf->len;
	}
	unsigned char *restrict b = vbuf->data + vbuf->len;
	(void)memcpy(b, data, n);
	vbuf->len += n;
	/* null-byte is reserved by vbuf_alloc() */
	b[n] = '\0';
	return vbuf;
}

int vbuf_vappendf(
	struct vbuffer *restrict *pvbuf, const char *restrict format,
	va_list args)
{
	struct vbuffer *restrict vbuf = *pvbuf;
	if (vbuf == NULL || vbuf->cap == vbuf->len) {
		/* allocation failure occurred, skip */
		return -1;
	}

	/* null-byte is reserved by vbuf_alloc() */
	int ret;
	{
		char *restrict s = (char *)(vbuf->data + vbuf->len);
		const size_t maxlen = vbuf->cap - vbuf->len;
		/* args may be needed again below; a va_list may only be
		 * consumed once, so pass a copy here. */
		va_list args0;
		va_copy(args0, args);
		ret = u8vsnprintf(s, maxlen + 1, format, args0);
		va_end(args0);
	}
	if (ret <= 0) {
		/* nothing is appended; the pass may have stored a prefix of
		 * the formatted text, so terminate at len again */
		vbuf->data[vbuf->len] = '\0';
		return ret;
	}
	/* 1 extra byte is reserved for detecting allocation failures; guard the
	 * addition so a len near SIZE_MAX cannot wrap want below cap */
	if ((size_t)ret < SIZE_MAX - vbuf->len - 1) {
		const size_t want = vbuf->len + (size_t)ret + 1;
		if (want <= vbuf->cap) {
			/* first try success */
			vbuf->len += (size_t)ret;
			return ret;
		}
		*pvbuf = vbuf_grow(vbuf, want);
		vbuf = *pvbuf;
	}
	/* when failed, append as much as possible */
	{
		char *restrict s = (char *)(vbuf->data + vbuf->len);
		const size_t maxlen = vbuf->cap - vbuf->len;
		size_t fill;
		(void)u8vsnprintf_stored(s, maxlen + 1, format, args, &fill);
		if ((size_t)ret < maxlen) {
			vbuf->len += (size_t)ret;
		} else {
			/* len == cap is the OOM marker; the engine may stop a
			 * whole codepoint short, so zero the gap through the
			 * reserved NUL slot to expose no stale bytes */
			(void)memset(s + fill, 0, maxlen + 1 - fill);
			vbuf->len = vbuf->cap;
		}
	}
	return ret;
}

int vbuf_appendf(
	struct vbuffer *restrict *pvbuf, const char *restrict format, ...)
{
	va_list args;
	va_start(args, format);
	const int ret = vbuf_vappendf(pvbuf, format, args);
	va_end(args);
	return ret;
}
