# SPDX-License-Identifier: GPL-3.0-or-later
"""Sample: plans which crew waters which greenhouse on which day."""


def plan_watering(greenhouses, crews, days):
    """Give every greenhouse a crew per day, never the same crew twice in a row."""
    rota = {}
    for day_number, day in enumerate(days):
        for position, greenhouse in enumerate(sorted(greenhouses)):
            rota[(day, greenhouse)] = crews[(day_number + position) % len(crews)]
    return rota
