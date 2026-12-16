// SPDX-License-Identifier: LGPL-2.1-only
// Sample: mixes two paint tins and names the result.

export function mixTins(first, second, litresOfFirst, litresOfSecond) {
  const total = litresOfFirst + litresOfSecond;
  const share = total === 0 ? 0 : litresOfFirst / total;
  const blend = (a, b) => Math.round(a * share + b * (1 - share));
  return {
    name: `${first.name}-${second.name}`,
    tint: [0, 1, 2].map((i) => blend(first.tint[i], second.tint[i])),
  };
}
