import { QuartzComponent, QuartzComponentConstructor } from "../types"

const NotFound: QuartzComponent = () => {
  return (
    <article class="popover-hint not-found">
      <h1>This page does not exist</h1>
      <p>
        The address may have a typo, or the page may have moved. Every project and write-up is
        listed on the <a href="/">home page</a>, and the search in the corner covers the full text of
        all of them.
      </p>
    </article>
  )
}

export default (() => NotFound) satisfies QuartzComponentConstructor
