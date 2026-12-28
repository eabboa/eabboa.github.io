import { QuartzComponent, QuartzComponentConstructor } from "../types"

const NotFound: QuartzComponent = () => {
  return (
    <article class="popover-hint not-found">
      <h1>This page does not exist</h1>
      <p>
        The address may have a typo, or the page may have moved. Every project and investigation is
        listed on the <a href="/#work">home page</a>, and the search at the top covers the full text
        of all of them.
      </p>
    </article>
  )
}

export default (() => NotFound) satisfies QuartzComponentConstructor
