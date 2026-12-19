/*-
 * Copyright 2013, winocm <winocm@icloud.com>
 * All rights reserved.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 * $Id$
 */

#ifndef __LZSS_H
#define __LZSS_H

#include <stddef.h>
#include <stdint.h>

/* Raw Okumura LZSS. lzss_decode returns (size_t)-1 if dst is too small;
   lzss_encode needs srclen + srclen / 8 + 64 bytes of dst. */
size_t  lzss_decode (uint8_t *dst, size_t dstcap, const uint8_t *src, size_t srclen);
size_t  lzss_encode (uint8_t *dst, const uint8_t *src, size_t srclen);
uint32_t adler32_update (uint32_t adler, const uint8_t *p, size_t n);

#endif /* __LZSS_H */
