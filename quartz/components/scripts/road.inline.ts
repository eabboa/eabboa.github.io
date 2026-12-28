import { Hit, RGB, Trail, heightAt, lightOf, nameSide } from "../../util/trails"

// One canvas draws the light trails everywhere: the road at dusk in the hero,
// the map of tactics while the investigations scroll by, and the road at dawn in the footer.
// The hero road turns into the map as you scroll.

/** Where the horizon sits in a scene, as a share of its height. Same value as --horizon in custom.scss */
const HORIZON = 0.62

const SAMPLES = 150
const Z_NEAR = 3.4
const Z_FAR = 520
const depth = Float64Array.from({ length: SAMPLES }, (_, k) =>
  Z_NEAR * Math.pow(Z_FAR / Z_NEAR, k / (SAMPLES - 1)),
) // prettier-ignore

type Box = { left: number; top: number; width: number; height: number }
type Strand = { trail: number; lane: number; high: number; gain: number; fan: number }

const clamp = (v: number) => Math.max(0, Math.min(1, v))
const ease = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2)
const rgba = (c: RGB, a: number) => `rgba(${c[0]},${c[1]},${c[2]},${a.toFixed(3)})`

/** Middle of the winding road at distance z, in metres */
const bend = (z: number) =>
  -4.6 * Math.exp(-(z - Z_NEAR) / 10) +
  12.5 * Math.sin(z / 25 - 0.5) * clamp((z - 6) / 26) +
  0.02 * z * Math.sin(z / 70)

document.addEventListener("nav", () => {
  const canvas = document.getElementById("road") as HTMLCanvasElement | null
  const g = canvas?.getContext("2d")
  if (!canvas || !g) return

  const hero = document.querySelector<HTMLElement>('[data-road="hero"]')
  const frame = document.querySelector<HTMLElement>('[data-road="map"]')
  const dawn = document.querySelector<HTMLElement>('[data-road="dawn"]')!
  const data = document.getElementById("road-data")
  const items = [...document.querySelectorAll<HTMLElement>("[data-trail]")]
  const trails: Trail[] = data
    ? JSON.parse(data.textContent!)
    : ["Incident-Response", "SIEM-Hunting", "Malware-Analysis", "Network-Forensics",
       "Incident-Response", "Malware-Analysis", "SIEM-Hunting", "Detection-Engineering"].map((area) => ({ slug: "", area, hits: [] })) // prettier-ignore
  const still = window.matchMedia("(prefers-reduced-motion: reduce)")

  // Red lights drive away on one side, the others come towards us on the other
  const colours = trails.map((t) => lightOf(t.area))
  const away = trails.map((t) => t.area === "Incident-Response" || t.area === "SIEM-Hunting")
  const seat = [0, 0]
  const lanes = trails.map((_, i) => {
    const side = away[i] ? 0 : 1
    const n = seat[side]++
    return (side ? 1 : -1) * (1.5 + (n % 4) * 1.75 + Math.floor(n / 4) * 0.8)
  })
  let strands: Strand[] = []
  const cars: Strand[] = trails.map((_, trail) => ({
    trail,
    lane: lanes[trail],
    high: 0.8,
    gain: 1,
    fan: 0,
  }))
  let width = 0
  let height = 0
  let ratio = 1
  const glow = [6, 22].map((shrink) => ({
    shrink,
    layer: document.createElement("canvas"),
  }))
  // everything that does not move between two frames is kept here
  const plate = document.createElement("canvas")
  const p = plate.getContext("2d")!
  let plateKey = ""
  let quickPlate = false

  function resize() {
    ratio = Math.min(window.devicePixelRatio || 1, 2)
    width = document.documentElement.clientWidth
    height = window.innerHeight
    for (const c of [canvas!, plate]) {
      c.width = Math.round(width * ratio)
      c.height = Math.round(height * ratio)
    }
    for (const { shrink, layer } of glow) {
      layer.width = Math.ceil(width / shrink)
      layer.height = Math.ceil(height / shrink)
    }
    const perTrail = width < 700 ? 5 : 8
    strands = trails.flatMap((_, i) =>
      Array.from({ length: perTrail }, (_, s) => {
        const r = Math.sin((i + 1) * 12.9898 + (s + 1) * 78.233) * 43758.5453
        const random = r - Math.floor(r)
        const across = s / (perTrail - 1) - 0.5
        return {
          trail: i,
          lane: lanes[i] + across * 1.25,
          high: (away[i] ? 0.75 : 0.6) + (s % 3) * 0.13 + random * 0.1,
          gain: 0.45 + random * 0.75,
          fan: across,
        }
      }),
    )
    plateKey = ""
    shapes.clear()
  }

  const box = (el: HTMLElement): Box => el.getBoundingClientRect()
  const inView = (b: Box) => b.top < height && b.top + b.height > 0

  function onRoad(b: Box, lane: number, high: number, z: number, out: [number, number]) {
    const narrow = b.width < 700
    const f = narrow ? b.height * 0.62 : Math.min(b.width * 0.62, b.height * 1.05)
    const horizon = b.top + b.height * HORIZON
    out[0] = b.left + b.width * (narrow ? 0.62 : 0.68) + (f * (bend(z) + lane)) / z
    out[1] = horizon + (f * (4.9 - high)) / z
  }

  const edges = (i: number): [number, number] => {
    const n = Math.max(1, trails.length - 1)
    return [0.04 + (0.92 * i) / n, 0.04 + (0.92 * ((i * 5) % trails.length)) / n]
  }

  // Both shapes are worked out once per size and only moved and mixed after that
  const shapes = new Map<string, Float32Array[]>()
  function shape(kind: "road" | "map", b: Box): Float32Array[] {
    const key = `${kind} ${b.width} ${b.height}`
    let made = shapes.get(key)
    if (!made) {
      const home = { left: 0, top: 0, width: b.width, height: b.height }
      const p: [number, number] = [0, 0]
      made = [...strands, ...cars].map((s) => {
        const line = new Float32Array(SAMPLES * 2)
        const [from, to] = edges(s.trail)
        for (let k = 0; k < SAMPLES; k++) {
          const u = k / (SAMPLES - 1)
          if (kind === "road") onRoad(home, s.lane, s.high, depth[k], p)
          else {
            p[0] = u * b.width
            p[1] = heightAt(trails[s.trail].hits, u, from, to) * b.height + s.fan * 4
          }
          line[k * 2] = p[0]
          line[k * 2 + 1] = p[1]
        }
        return line
      })
      if (shapes.size > 4) shapes.clear()
      shapes.set(key, made)
    }
    return made
  }

  const at: [number, number] = [0, 0]
  type Mix = { road: Box | null; map: Box | null; roads: Float32Array[]; maps: Float32Array[] }
  const mixOf = (road: Box | null, map: Box | null): Mix => ({
    road,
    map,
    roads: road ? shape("road", road) : [],
    maps: map ? shape("map", map) : [],
  })
  function point(index: number, k: number, mix: Mix, mx: number, my: number) {
    const { road, map } = mix
    if (road) {
      at[0] = road.left + mix.roads[index][k * 2]
      at[1] = road.top + mix.roads[index][k * 2 + 1]
    }
    if (map && (mx > 0 || !road)) {
      const x = map.left + mix.maps[index][k * 2]
      const y = map.top + mix.maps[index][k * 2 + 1]
      at[0] = road ? at[0] + (x - at[0]) * mx : x
      at[1] = road ? at[1] + (y - at[1]) * my : y
    }
  }

  // A trail is drawn in pieces: on the road it dims with distance, in the map it fades at both ends
  const cuts = [
    0, 3, 6, 10, 14, 17, 20, 23, 26, 29, 32, 36, 42, 56, 70, 82, 94, 106, 118, 128, 135, 140, 144,
    147, 149,
  ]
  const pieces = cuts.slice(1).map((end, i) => {
    const start = cuts[i]
    const mid = (start + end) / 2 / (SAMPLES - 1)
    const z = depth[Math.round((start + end) / 2)]
    return {
      start,
      end,
      onRoad: Math.min(1, Math.pow(19 / z, 1.05)),
      // on a phone the road ends with the scene, so it dissolves before the text below
      onPhone: clamp((z - 6.2) / 5),
      onMap: clamp(mid * 11) * clamp((1 - mid) * 11),
    }
  })

  // which trail is lit in the map, and how strongly each one glows right now
  let lit = 0
  let hovered = -1
  const level = trails.map(() => 0)

  function drawStrands(
    c: CanvasRenderingContext2D,
    mix: Mix,
    morph: number,
    strength: number,
    quick: boolean,
  ) {
    c.lineJoin = "round"
    c.lineCap = "butt"
    const phone = width < 900
    strands.forEach((s, index) => {
      // while the page moves, half of the strands at twice the light look the same
      if (quick && index % 2) return
      const m = clamp(morph * 1.25 - (s.trail / trails.length) * 0.25)
      // the road is pulled straight first and opens up into the map after that
      const mx = ease(clamp(m * 1.7))
      const my = ease(clamp(m * 1.5 - 0.5))
      const v = level[s.trail]
      const base = strength * s.gain * (1 - 0.45 * Math.sin(Math.PI * m)) * (quick ? 1.9 : 1)
      const colour = colours[s.trail]
      for (const piece of pieces) {
        const near = phone ? piece.onPhone : 1
        const a =
          base * (0.34 * piece.onRoad * near * (1 - m) + (0.045 + 0.42 * v * v) * piece.onMap * m)
        if (a < 0.004) continue
        c.beginPath()
        for (let k = piece.start; k <= piece.end; k++) {
          point(index, k, mix, mx, my)
          if (k > piece.start) c.lineTo(at[0], at[1])
          else c.moveTo(at[0], at[1])
        }
        c.strokeStyle = rgba(colour, a)
        c.lineWidth = 1.15
        c.stroke()
        if (quick) continue
        c.strokeStyle = rgba(colour, a * 0.2)
        c.lineWidth = 4.5
        c.stroke()
      }
    })
  }

  function bloom(c: CanvasRenderingContext2D, source: HTMLCanvasElement, amount: number) {
    for (const { layer, shrink } of glow) {
      const l = layer.getContext("2d")!
      l.globalCompositeOperation = "copy"
      l.imageSmoothingQuality = "high"
      l.drawImage(source, 0, 0, layer.width, layer.height)
      c.globalAlpha = amount * (shrink > 10 ? 0.75 : 0.6)
      c.imageSmoothingQuality = "high"
      c.drawImage(layer, 0, 0, width, height)
    }
    c.globalAlpha = 1
  }

  function drawPoints(c: CanvasRenderingContext2D, map: Box, m: number) {
    trails.forEach((trail, i) => {
      const v = level[i]
      for (const hit of trail.hits) {
        const x = map.left + hit.u * map.width
        const y = map.top + hit.v * map.height
        c.fillStyle = rgba(colours[i], m * (0.28 + 0.72 * v))
        c.beginPath()
        c.arc(x, y, 2 + 3 * v, 0, 7)
        c.fill()
        if (v > 0.05) {
          c.fillStyle = rgba([255, 255, 255], m * v)
          c.beginPath()
          c.arc(x, y, 2 * v, 0, 7)
          c.fill()
        }
      }
    })
  }

  /** Cars: soft bright stretches that travel along the trails */
  function drawCars(mix: Mix, morph: number, time: number, gain: number) {
    const map = mix.map && !mix.road
    const between = morph > 0.02 && morph < 0.98
    if (between) return
    g!.lineCap = "round"
    trails.forEach((_, i) => {
      if (map && level[i] < 0.4) return
      const index = strands.length + i
      const each = map ? 1 : 2
      for (let n = 0; n < each; n++) {
        const speed = map ? 0.13 : 0.05 + ((i * 7) % 5) * 0.006
        let head = (time * speed + i * 0.379 + n / each) % 1
        const fade =
          gain *
          Math.min(1, head * 7, (1 - head) * 7) *
          (map ? level[i] : 1) *
          (width < 900 && !map
            ? clamp((depth[Math.round((away[i] ? head : 1 - head) * (SAMPLES - 1))] - 7) / 6)
            : 1)
        // the red lights drive away, the others come closer. In the map all go left to right
        const forward = away[i] || !!map
        if (!forward) head = 1 - head
        const tail = clamp(head + (forward ? -0.075 : 0.075))
        const near = map ? 1 : Math.min(2.4, 11 / depth[Math.round(head * (SAMPLES - 1))] + 0.3)
        g!.beginPath()
        let first: [number, number] = [0, 0]
        for (let q = 0; q <= 10; q++) {
          const k = (tail + ((head - tail) * q) / 10) * (SAMPLES - 1)
          const k0 = Math.min(SAMPLES - 2, Math.floor(k))
          point(index, k0, mix, 0, 0)
          const [x0, y0] = at
          point(index, k0 + 1, mix, 0, 0)
          const x = x0 + (at[0] - x0) * (k - k0)
          const y = y0 + (at[1] - y0) * (k - k0)
          if (q) g!.lineTo(x, y)
          else {
            first = [x, y]
            g!.moveTo(x, y)
          }
          if (q === 10) at[0] = x
          if (q === 10) at[1] = y
        }
        const light = (alpha: number, c: RGB) => {
          const run = g!.createLinearGradient(first[0], first[1], at[0], at[1])
          run.addColorStop(0, rgba(c, 0))
          run.addColorStop(1, rgba(c, alpha * fade))
          return run
        }
        g!.strokeStyle = light(0.3, colours[i])
        g!.lineWidth = 8 * near
        g!.stroke()
        g!.strokeStyle = light(0.95, [255, 248, 236])
        g!.lineWidth = 1.8 * near
        g!.stroke()
      }
    })
  }

  // names of the techniques, written beside the lit trail
  const names = document.createElement("div")
  names.className = "trace-names"
  frame?.append(names)
  function writeNames() {
    if (!frame) return
    names.replaceChildren(
      ...trails[lit].hits.map((hit: Hit, i) => {
        const el = document.createElement("span")
        el.textContent = hit.name
        el.className = nameSide(trails[lit].hits, i)
        el.style.left = `${hit.u * 100}%`
        el.style.top = `${hit.v * 100}%`
        return el
      }),
    )
    // try the places around each point and keep the one that hides the least
    const area = box(frame)
    const { hits } = trails[lit]
    const [from, to] = edges(lit)
    const taken: DOMRect[] = []
    ;[...(names.children as HTMLCollectionOf<HTMLElement>)].forEach((el, i) => {
      const side = nameSide(hits, i)
      const other = side === "above" ? "below" : "above"
      let best = { cost: Infinity, place: side as string, shift: 0 }
      for (const place of [side, `${side} far`, "right", "left", other, `${other} far`]) {
        el.className = place
        el.style.marginLeft = ""
        const r = el.getBoundingClientRect()
        const shift =
          Math.min(0, area.left + area.width + 8 - r.right) || Math.max(0, area.left - 8 - r.left)
        const left = r.left + shift
        const right = r.right + shift
        let cost = place.includes("far") ? 1.5 : place === side ? 0 : 1
        for (const o of taken)
          if (left < o.right + 5 && right > o.left - 5 && r.top < o.bottom && r.bottom > o.top)
            cost += 100
        for (let q = 0; q <= 240; q++) {
          const x = area.left + (q / 240) * area.width
          const y = area.top + heightAt(hits, q / 240, from, to) * area.height
          if (x > left && x < right && y > r.top && y < r.bottom) cost += 0.7
        }
        if (cost < best.cost) best = { cost, place, shift }
      }
      el.className = best.place
      el.style.marginLeft = `${best.shift}px`
      taken.push(el.getBoundingClientRect())
    })
  }

  function choose(i: number) {
    if (i < 0 || i === lit) return
    items[lit]?.classList.remove("lit")
    lit = i
    items[lit]?.classList.add("lit")
    writeNames()
    wake()
  }

  function chooseByScroll() {
    if (!items.length || hovered >= 0) return
    const line = height * (width < 1200 ? 0.68 : 0.5)
    let best = 0
    let distance = Infinity
    items.forEach((item, i) => {
      const b = item.getBoundingClientRect()
      const d = Math.abs(b.top + b.height / 2 - line)
      if (d < distance) [distance, best] = [d, i]
    })
    choose(best)
  }

  let running = false
  let stopped = false
  let last = 0
  function frameLoop(now: number) {
    running = false
    if (stopped) return
    const dt = Math.min(0.05, (now - last) / 1000)
    last = now
    let moving = false
    level.forEach((v, i) => {
      const target = i === lit ? 1 : 0
      const next = still.matches ? target : v + (target - v) * Math.min(1, dt * 9)
      level[i] = Math.abs(target - next) < 0.01 ? target : next
      if (level[i] !== target) moving = true
    })

    const heroBox = hero && box(hero)
    const mapBox = frame && box(frame)
    const dawnBox = box(dawn)
    g!.setTransform(ratio, 0, 0, ratio, 0, 0)
    g!.globalCompositeOperation = "source-over"
    g!.clearRect(0, 0, width, height)

    let road: Box | null = null
    let map: Box | null = null
    let morph = 0
    let strength = 1
    if (heroBox && mapBox && mapBox.top + mapBox.height > 0) {
      const start = height * 0.12
      const end = Math.max(start + 1, mapBox.top + window.scrollY - height * 0.3)
      morph = clamp((window.scrollY - start) / (end - start))
      road = morph < 1 ? heroBox : null
      map = morph > 0 ? mapBox : null
    } else if (inView(dawnBox)) {
      road = dawnBox
      strength = 0.8
    }

    if (road || map) {
      const mix = mixOf(road, map)
      const key = [road?.top, road?.height, map?.top, map?.height, morph, strength, ...level]
        .map((v) => (v ?? -1).toFixed(2))
        .join()
      const changed = key !== plateKey
      if (changed || quickPlate) {
        const quick = changed && plateKey !== ""
        plateKey = key
        quickPlate = quick
        if (quick) moving = true
        p.setTransform(ratio, 0, 0, ratio, 0, 0)
        p.globalCompositeOperation = "source-over"
        p.clearRect(0, 0, width, height)
        p.globalCompositeOperation = "lighter"
        drawStrands(p, mix, morph, strength, quick)
        bloom(p, plate, 0.9)
        if (map) drawPoints(p, map, ease(clamp(morph * 2 - 1)))
      }
      g!.setTransform(1, 0, 0, 1, 0, 0)
      g!.drawImage(plate, 0, 0)
      if (!still.matches) {
        g!.setTransform(ratio, 0, 0, ratio, 0, 0)
        g!.globalCompositeOperation = "lighter"
        drawCars(mix, morph, now / 1000, strength)
        moving = true
      }
    }
    frame?.classList.toggle("ready", morph > 0.85)
    if (moving) wake()
  }

  function wake() {
    if (running || stopped || document.hidden) return
    running = true
    requestAnimationFrame(frameLoop)
  }

  const abort = new AbortController()
  const on = { signal: abort.signal, passive: true }
  window.addEventListener("scroll", () => (chooseByScroll(), wake()), on)
  window.addEventListener("resize", () => (resize(), writeNames(), chooseByScroll(), wake()), on)
  document.addEventListener("visibilitychange", wake, on)
  items.forEach((item, i) => {
    item.addEventListener("pointerenter", (e) => {
      if (e.pointerType !== "mouse") return
      hovered = i
      choose(i)
    }, on) // prettier-ignore
    item.addEventListener("pointerleave", () => (hovered = -1), on)
    item.addEventListener("focusin", () => ((hovered = i), choose(i)), on)
    item.addEventListener("focusout", () => (hovered = -1), on)
  })
  window.addCleanup(() => {
    abort.abort()
    names.remove()
    stopped = true
  })

  resize()
  level[lit] = 1
  items[lit]?.classList.add("lit")
  document.fonts.ready.then(writeNames)
  chooseByScroll()
  wake()
})
