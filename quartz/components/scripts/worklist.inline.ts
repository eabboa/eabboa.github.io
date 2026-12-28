function setupWorkList() {
  const work = document.getElementById("work")
  if (!work) return

  const form = work.querySelector(".filter") as HTMLFormElement
  const input = form.querySelector("input") as HTMLInputElement
  const clear = form.querySelector(".filter-clear") as HTMLButtonElement
  const count = form.querySelector(".filter-count") as HTMLOutputElement
  const empty = work.querySelector(".filter-empty") as HTMLElement
  const rows = [...work.querySelectorAll<HTMLElement>(".record")]
  const groups = [...work.querySelectorAll<HTMLElement>(".record-scroll > section")]
  const pane = work.querySelector(".previews") as HTMLElement
  const previews = [...work.querySelectorAll<HTMLElement>(".preview")]
  let timer = 0

  function select(row: HTMLElement | undefined) {
    if (!row) return
    const slug = row.querySelector("a")!.dataset.record
    rows.forEach((r) => r.classList.toggle("selected", r === row))
    previews.forEach((p) => (p.hidden = p.dataset.preview !== slug))
  }

  function apply() {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean)
    let shown = 0
    for (const row of rows) {
      const match = words.every((word) => row.dataset.search!.includes(word))
      row.hidden = !match
      if (match) shown++
    }
    groups.forEach((g) => (g.hidden = !g.querySelector(".record:not([hidden])")))
    form.dataset.state = words.length === 0 ? "" : shown > 0 ? "match" : "none"
    input.setAttribute("aria-invalid", String(words.length > 0 && shown === 0))
    clear.hidden = words.length === 0
    empty.hidden = shown > 0
    pane.classList.toggle("no-match", shown === 0)
    count.textContent = `${shown} of ${rows.length}`
    const selected = rows.find((r) => r.classList.contains("selected"))
    if (!selected || selected.hidden) select(rows.find((r) => !r.hidden))

    const url = new URL(window.location.href)
    if (words.length > 0) url.searchParams.set("filter", input.value.trim())
    else url.searchParams.delete("filter")
    history.replaceState(history.state, "", url)
  }

  const abort = new AbortController()
  const { signal } = abort
  for (const row of rows) {
    // wait a moment, so crossing other rows on the way to the preview does not change it
    row.addEventListener(
      "pointerenter",
      () => {
        clearTimeout(timer)
        timer = window.setTimeout(() => select(row), 110)
      },
      { signal },
    )
    row.addEventListener("pointerleave", () => clearTimeout(timer), { signal })
    row.addEventListener("focusin", () => select(row), { signal })
  }
  input.addEventListener("input", apply, { signal })
  form.addEventListener("submit", (e) => e.preventDefault(), { signal })
  clear.addEventListener(
    "click",
    () => {
      input.value = ""
      apply()
      input.focus()
    },
    { signal },
  )
  document.querySelectorAll<HTMLAnchorElement>("a[data-filter]").forEach((link) =>
    link.addEventListener(
      "click",
      (e) => {
        if (e.ctrlKey || e.metaKey || e.shiftKey) return
        e.preventDefault()
        e.stopPropagation()
        input.value = link.dataset.filter!
        apply()
        work.scrollIntoView()
        input.focus({ preventScroll: true })
      },
      { signal },
    ),
  )
  window.addCleanup(() => {
    abort.abort()
    clearTimeout(timer)
  })

  const asked = new URLSearchParams(window.location.search).get("filter")
  if (asked) {
    input.value = asked
    apply()
  } else {
    input.value = ""
    select(rows[0])
  }
}

document.addEventListener("nav", setupWorkList)
