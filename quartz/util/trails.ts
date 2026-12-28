// Shared by the build (SVG) and the browser (canvas), so it must not import anything

export type Hit = { id: string; name: string; u: number; v: number }
export type Trail = { slug: string; area: string; hits: Hit[] }
export type RGB = [number, number, number]

/** Light colours on the road, one per field */
export const lights: Record<string, RGB> = {
  "Network-Forensics": [112, 196, 255],
  "SIEM-Hunting": [255, 190, 84],
  "Incident-Response": [255, 72, 46],
  "Malware-Analysis": [255, 232, 206],
  "Detection-Engineering": [84, 230, 184],
}
export const lightOf = (area: string): RGB => lights[area] ?? [255, 206, 140]

/** A name goes above a point where the trail peaks and below one where it dips */
export function nameSide(hits: Hit[], i: number): "above" | "below" {
  if (hits.length === 1) return hits[0].v < 0.5 ? "above" : "below"
  const before = hits[i - 1]?.v ?? hits[i + 1]?.v ?? 0.5
  const after = hits[i + 1]?.v ?? hits[i - 1]?.v ?? 0.5
  return hits[i].v < (before + after) / 2 ? "above" : "below"
}

const smooth = (t: number) => t * t * (3 - 2 * t)

/** Height of a trail at u, both from 0 to 1. `from` and `to` are its heights at the two edges */
export function heightAt(hits: Hit[], u: number, from: number, to: number): number {
  let u0 = -0.02
  let v0 = from
  for (const hit of hits) {
    if (u <= hit.u) return v0 + (hit.v - v0) * smooth((u - u0) / (hit.u - u0 || 1))
    u0 = hit.u
    v0 = hit.v
  }
  return v0 + (to - v0) * smooth(Math.min(1, (u - u0) / (1.02 - u0)))
}

/** SVG path of one trail in a box of w by h */
export function trailPath(hits: Hit[], w: number, h: number, from = 0.5, to = 0.5): string {
  const steps = 420
  let d = ""
  for (let i = 0; i <= steps; i++) {
    const u = i / steps
    d += `${i ? "L" : "M"}${(u * w).toFixed(1)} ${(heightAt(hits, u, from, to) * h).toFixed(1)}`
  }
  return d
}

/** Small repeatable random numbers, so a page always gets the same picture */
export function seeded(text: string): () => number {
  let s = 7
  for (const c of text) s = (s * 31 + c.codePointAt(0)!) % 2147483647
  return () => (s = (s * 16807) % 2147483647) / 2147483647
}

/** Outline of a range of hills in a 1440 by 200 box */
export function hillPath(
  seed: string,
  base: number,
  height: number,
  step: number,
  floor = 206,
): string {
  const random = seeded(seed)
  // a few waves of different length, without hard corners
  const waves = [310, 150, 74, 37, 19].map((length, i) => ({
    length: length * (0.8 + random() * 0.4),
    phase: random() * 6.28,
    size: Math.pow(0.52, i),
  }))
  let d = `M0 ${floor}`
  for (let x = 0; x <= 1440; x += step) {
    let swell = 0
    for (const w of waves) swell += w.size * (1 - Math.abs(Math.sin(x / w.length + w.phase)) * 1.6)
    d += `L${x} ${(base - swell * height * 0.5).toFixed(1)}`
  }
  return d + `L1440 ${floor}L0 ${floor}Z`
}
