// Click a screenshot to read it at full size
document.addEventListener("nav", () => {
  // code wider than the column scrolls, so the keyboard has to reach it
  for (const code of document.querySelectorAll<HTMLElement>("article pre > code")) {
    if (code.scrollWidth > code.clientWidth) code.tabIndex = 0
  }

  const images = document.querySelectorAll<HTMLImageElement>(".center article img")
  if (images.length === 0) return

  const dialog = document.createElement("dialog")
  dialog.className = "zoom"
  const large = document.createElement("img")
  const close = document.createElement("button")
  close.type = "button"
  close.textContent = "Close"
  dialog.append(close, large)
  document.body.append(dialog)
  dialog.addEventListener("click", (e) => {
    if (e.target !== large) dialog.close()
  })

  // the search box stops Escape from reaching the dialog, so close it here
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape" && dialog.open) dialog.close()
  }
  document.addEventListener("keydown", onKey, true)

  for (const image of images) {
    if (image.closest("a")) continue
    const open = () => {
      large.src = image.currentSrc || image.src
      large.alt = image.alt
      dialog.showModal()
    }
    image.tabIndex = 0
    image.setAttribute("role", "button")
    image.classList.add("zoomable")
    image.addEventListener("click", open)
    image.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault()
        open()
      }
    })
  }
  window.addCleanup(() => {
    document.removeEventListener("keydown", onKey, true)
    dialog.remove()
  })
})
