// Checks, in a real browser engine, that the signing page draws every value in
// the order it is stored in, and that the same page without the `<bdo
// dir="ltr">` around each value does not. It uses Playwright's Chromium, so it
// says nothing about other engines.
//
// Run by hand, from a directory with Playwright installed:
//
//   TATARUS_PAGE_DUMP=<dir> TATARUS_PAGE_ARGUMENTS='{"amount_minor":250000,"currency":"USD","destination":"1234 אבג 5678"}' \
//     cargo test -p tatarus-approval --test verifier_page -- --ignored dump_a_page
//   node bidi_order.cjs <dir>/page.html
//
// It exits 0 when every string is in stored order with the element and at
// least one is not without it.
const { chromium } = require('playwright');
const fs = require('fs');

const MARKER = '1234 אבג 5678';
const page = fs.readFileSync(process.argv[2], 'utf8');
if (!page.includes(MARKER)) {
  console.error('the page was not made with the destination named in the header');
  process.exit(2);
}
const strings = [
  MARKER,
  '12 א 34 ב 56',
  '12 اب 34 ج 56',
  'acct 991 א 4567 ב 12',
  'א 1 ב 2 ג 3',
];

(async () => {
  const browser = await chromium.launch();
  let reorderedWith = 0;
  let reorderedWithout = 0;
  for (const text of strings) {
    const html = page.replace(MARKER, text);
    const variants = {
      with: html,
      without: html.replace(/<bdo dir="ltr">/g, '').replace(/<\/bdo>/g, ''),
    };
    for (const [name, content] of Object.entries(variants)) {
      const tab = await browser.newPage({ viewport: { width: 900, height: 900 } });
      await tab.setContent(content);
      const lefts = await tab.evaluate((needle) => {
        const cell = [...document.querySelectorAll('td')].find((c) => c.textContent.includes(needle));
        const node = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT).nextNode();
        const out = [];
        const word = /\S+/g;
        let match;
        while ((match = word.exec(node.textContent))) {
          const range = document.createRange();
          range.setStart(node, match.index);
          range.setEnd(node, match.index + match[0].length);
          out.push(Math.round(range.getBoundingClientRect().left));
        }
        return out;
      }, text);
      // Drawn in stored order when each word starts to the right of the one before.
      const inOrder = lefts.every((x, i) => i === 0 || lefts[i - 1] < x);
      if (!inOrder) {
        if (name === 'with') reorderedWith += 1;
        else reorderedWithout += 1;
      }
      console.log(`${name.padEnd(7)} ${JSON.stringify(text)} -> ${inOrder ? 'stored order' : 'REORDERED'} ${lefts}`);
      await tab.close();
    }
  }
  console.log(`with the element: ${reorderedWith} reordered of ${strings.length}; without it: ${reorderedWithout}`);
  await browser.close();
  process.exit(reorderedWith === 0 && reorderedWithout > 0 ? 0 : 1);
})().catch((error) => {
  console.error(error);
  process.exit(2);
});
