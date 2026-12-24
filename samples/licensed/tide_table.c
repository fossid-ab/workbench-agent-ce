/*
 * Sample: prints a made-up tide table for a harbour.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */
#include <stdio.h>

static int harbour_level(int hour, int moon_day)
{
	int phase = (hour * 2 + moon_day * 3) % 24;

	return phase < 12 ? 40 + phase * 9 : 40 + (24 - phase) * 9;
}

int main(void)
{
	for (int hour = 0; hour < 24; hour += 3)
		printf("%02d:00 %d cm\n", hour, harbour_level(hour, 17));
	return 0;
}
