// Core user journeys on a desktop (1400 px) and a phone-sized (390 px)
// viewport: first-run tour → upload → plain-language summary → safety
// checks → Expert mode → read a function → flow graph → rename.
import { expect, Page, test } from '@playwright/test';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

// A small benign corpus program with symbols (`make corpus`); /bin/ls is a
// fallback so the test also runs on a fresh checkout.
const SAMPLE = [
  process.env.E2E_SAMPLE,
  resolve('../corpus/out/switches-arm64-O0'),
  resolve('../corpus/out/switches-x86_64-O0'),
  '/bin/ls',
].find((p): p is string => Boolean(p && existsSync(p)))!;

/** Fail on uncaught page errors and console errors. */
function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });
  return errors;
}

/** Start in Simple mode with the tour already seen. */
async function fresh(page: Page) {
  await page.addInitScript(() => {
    if (!sessionStorage.getItem('e2e-init')) {
      sessionStorage.setItem('e2e-init', '1');
      localStorage.setItem('drishti-tour', '1');
      localStorage.setItem('drishti-mode', 'simple');
    }
  });
}

async function upload(page: Page) {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'What would you like to check?' })).toBeVisible();
  await page.locator('input[type=file]').setInputFiles(SAMPLE);
  await expect(page).toHaveURL(/#\/b\/[0-9a-f]{64}\/overview/);
  await expect(page.locator('.vh-name')).toHaveText(SAMPLE.split('/').pop()!);
  // The verdict has a plain-language title (e.g. "Looks normal").
  await expect(page.locator('.vh-title')).not.toBeEmpty();
}

/** The page never scrolls sideways (phone layouts). */
async function expectNoHorizontalScroll(page: Page) {
  const over = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(over).toBeLessThanOrEqual(1);
}

async function openFunction(page: Page, query: string) {
  const search = page.getByRole('searchbox', { name: 'Search functions' });
  await search.fill(query);
  // Analysis runs automatically on open; the list fills when it is done.
  const row = page.locator('a.fnrow', { hasText: query }).first();
  await expect(row).toBeVisible({ timeout: 30_000 });
  await row.click();
  await expect(page).toHaveURL(/\/code\?a=0x[0-9a-f]+/);
  await expect(page.locator('.code-head h2')).toContainText(query);
  await expect(page.locator('.listing .insn').first()).toBeVisible();
}

async function graphAndBack(page: Page) {
  await page.locator('.code-head').getByRole('button', { name: 'Graph' }).click();
  await expect(page).toHaveURL(/\/graph\?a=/);
  await expect(page.locator('g.gnode').first()).toBeVisible();
  expect(await page.locator('g.gnode').count()).toBeGreaterThan(0);
  await page.locator('.code-head').getByRole('button', { name: 'Listing' }).click();
  await expect(page).toHaveURL(/\/code\?a=/);
}

async function rename(page: Page, to: string) {
  page.once('dialog', (d) => d.accept(to));
  await page.locator('.code-head').getByRole('button', { name: 'Rename' }).click();
  await expect(page.getByRole('status')).toContainText(`Renamed to ${to}`);
  await expect(page.locator('.code-head h2')).toHaveText(to);
}

/** Code → IR: Drishti's own IR with the recovered frame and signature, and
 * the selection carried back to the instruction listing. */
async function irView(page: Page) {
  const tabs = page.getByRole('tablist', { name: 'Code view' });
  await tabs.getByRole('tab', { name: 'IR' }).click();
  await expect(page.locator('.ir-head')).toContainText('operations from');
  await expect(page.locator('.ir-frame')).toContainText('argument');
  const grp = page.locator('.ir-grp').nth(1);
  const addr = await grp.getAttribute('data-addr');
  await grp.click();
  await tabs.getByRole('tab', { name: 'Instructions' }).click();
  await expect(page.locator(`.insn.sel[data-addr="${addr}"]`)).toBeVisible();
}

/** Advanced search: an instruction pattern, then jump to a hit. */
async function searchCode(page: Page) {
  await page.keyboard.press('/');
  await expect(page.locator('.code-head h2', { hasText: 'Search' })).toBeVisible();
  await page.getByRole('tab', { name: 'Instructions' }).click();
  await page.getByRole('textbox', { name: 'Search query' }).fill('ret');
  await page.locator('form.search-form button[type=submit]').click();
  await expect(page.locator('.search-sum')).toContainText('match');
  const hit = page.locator('.shit').first();
  await expect(hit).toContainText('ret');
  await hit.click();
  await expect(page).toHaveURL(/\/code\?a=0x[0-9a-f]+/);
}

test('desktop: first visit shows a short tour', async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto('/');
  const tour = page.getByRole('dialog', { name: 'Introduction' });
  await expect(tour).toBeVisible();
  await tour.getByRole('button', { name: 'Next' }).click();
  await tour.getByRole('button', { name: 'Skip' }).click();
  await expect(tour).toBeHidden();
  await page.reload();
  await expect(page.getByRole('dialog', { name: 'Introduction' })).toBeHidden();
  expect(errors).toEqual([]);
});

test('desktop: summary, safety checks, expert mode, read a function, graph, rename', async ({ page }) => {
  const errors = watchErrors(page);
  await fresh(page);
  await upload(page);
  const nav = page.locator('nav.sidenav');
  await expect(nav.getByRole('link', { name: 'Safety checks' })).toBeVisible();
  // Simple mode hides the code views.
  await expect(nav.getByRole('link', { name: 'Code' })).toHaveCount(0);
  await nav.getByRole('link', { name: 'Safety checks' }).click();
  await expect(page.getByRole('heading', { name: 'Safety checks', level: 1 })).toBeVisible();
  // Weak spots: the static input→sink audit (shown in both modes).
  await nav.getByRole('link', { name: 'Weak spots' }).click();
  await expect(page.getByText('could reach a risky operation')).toBeVisible();
  await page.getByRole('group', { name: 'Detail level' }).getByRole('button', { name: 'Expert' }).click();
  await nav.getByRole('link', { name: 'Functions' }).click();
  // Plain-English query translates to the function-query language.
  const nlBox = page.getByRole('searchbox', { name: 'Ask for functions in plain English' });
  await nlBox.fill('functions that run shell commands');
  await nlBox.press('Enter');
  await expect(page.locator('.fn-nl-info')).toBeVisible();
  await openFunction(page, 'main');
  await irView(page);
  await graphAndBack(page);
  await rename(page, 'main_desktop');
  // The rename shows in the function list too (✎ marks user names).
  await expect(page.locator('aside.side a.fnrow', { hasText: 'main_desktop' })).toContainText('✎');
  await searchCode(page);
  // Back to Simple: the code view goes away and the summary returns.
  await page.getByRole('group', { name: 'Detail level' }).getByRole('button', { name: 'Simple' }).click();
  await expect(page).toHaveURL(/\/overview/);
  expect(errors).toEqual([]);
});

/** Data & sensors and Rules & thresholds: the two new plain-language pages. */
async function dataAndRules(page: Page) {
  const nav = page.locator('nav.sidenav');
  await nav.getByRole('link', { name: 'Data & sensors' }).click();
  await expect(page.getByRole('heading', { name: 'Data & sensors' })).toBeVisible();
  await expect(page.locator('.att-tools .chip').first()).toBeVisible();
  // The sample reaches no private APIs, so the list may be empty; when it is
  // not, a card expands to show the evidence behind the source.
  const cards = page.locator('.data-src');
  if ((await cards.count()) > 0) {
    await cards.first().locator('summary').click();
    await expect(cards.first().locator('.data-body')).toBeVisible();
  }
  await expectNoHorizontalScroll(page);
  await nav.getByRole('link', { name: 'Rules & thresholds' }).click();
  await expect(page.getByRole('heading', { name: 'Rules & thresholds' })).toBeVisible();
  // The walk runs on demand; it either finds rules or explains why it cannot.
  await expect(page.locator('.rule, .bad').first()).toBeVisible({ timeout: 30_000 });
  await expectNoHorizontalScroll(page);
}

test('desktop: data & sensors and rules pages', async ({ page }) => {
  const errors = watchErrors(page);
  await fresh(page);
  await upload(page);
  await dataAndRules(page);
  expect(errors).toEqual([]);
});

/** Decompiler tab (B9): C, instructions and the block map stay in sync. */
async function decompilerTab(page: Page) {
  await page.getByRole('group', { name: 'Detail level' }).getByRole('button', { name: 'Expert' }).click();
  const nav = page.locator('nav.sidenav');
  await nav.getByRole('link', { name: 'Functions' }).click();
  await openFunction(page, 'main');
  await nav.getByRole('link', { name: 'Decompiler' }).click();
  await expect(page).toHaveURL(/\/decompile/);
  const line = page.locator('.decomp-lines .c-line.mapped').nth(2);
  await expect(line).toBeVisible({ timeout: 30_000 });
  // A C line lights up the instructions it came from, and their block.
  await line.click();
  await expect(line).toHaveClass(/sel/);
  expect(await page.locator('.decomp-listing .insn.sel').count()).toBeGreaterThan(0);
  expect(await page.locator('.gnode.mini.sel').count()).toBeGreaterThan(0);
  // An instruction finds its line again.
  const insn = page.locator('.decomp-listing .insn.sel').first();
  const addr = await insn.getAttribute('data-addr');
  await page.locator('.decomp-listing .insn').first().click();
  await page.locator(`.decomp-listing .insn[data-addr="${addr}"]`).click();
  expect(await page.locator('.decomp-lines .c-line.sel').count()).toBeGreaterThan(0);
  // The right pane toggles to the IR.
  await page.getByRole('tablist', { name: 'Right pane' }).getByRole('tab', { name: 'IR' }).click();
  await expect(page.locator('.decomp-listing .ir-grp').first()).toBeVisible();
  // The AI panel opens with its tasks (no model is asked here).
  await page.locator('.code-head').getByRole('button', { name: 'AI', exact: true }).click();
  const panel = page.getByRole('complementary', { name: 'AI suggestions' });
  await expect(panel).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Suggest a name' })).toBeEnabled();
  await expect(panel.getByRole('button', { name: 'Explain selected lines' })).toBeEnabled();
  await panel.getByRole('button', { name: 'Close' }).click();
  await expectNoHorizontalScroll(page);
}

test('desktop: decompiler tab', async ({ page }) => {
  const errors = watchErrors(page);
  await fresh(page);
  await upload(page);
  await decompilerTab(page);
  expect(errors).toEqual([]);
});

/** Engines compared: the disagreement list and the synced pseudocode panes. */
async function compareEngines(page: Page) {
  // The comparison lives in the Expert-only technical views.
  await page.getByRole('group', { name: 'Detail level' }).getByRole('button', { name: 'Expert' }).click();
  const nav = page.locator('nav.sidenav');
  await nav.getByRole('link', { name: 'Engines compared' }).click();
  await expect(page.getByRole('heading', { name: 'Engines compared' })).toBeVisible();
  // The engine chips render as soon as the first comparison answers, even
  // while another engine is still analysing.
  await expect(page.locator('.cmp-chip').first()).toBeVisible({ timeout: 120_000 });
  await expectNoHorizontalScroll(page);
  const rows = page.locator('.cmp-row');
  if ((await rows.count()) > 0) {
    await rows.first().click();
    await expect(page.locator('.cmp-sheet')).toBeVisible();
    expect(await page.locator('.cmp-pane').count()).toBeGreaterThan(0);
    // Drishti's own decompiler is always one of the panes, with code.
    const own = page.locator('.cmp-pane', { has: page.locator('.cmp-pane-head b', { hasText: 'Drishti' }) });
    await expect(own).toBeVisible();
    await expect(own.locator('.cmp-line').first()).toBeVisible({ timeout: 30_000 });
    await expectNoHorizontalScroll(page);
  }
}

test('desktop: engines compared', async ({ page }) => {
  // Ghidra's first import of a file takes seconds; angr's CFG adds more.
  test.setTimeout(180_000);
  const errors = watchErrors(page);
  await fresh(page);
  await upload(page);
  await compareEngines(page);
  expect(errors).toEqual([]);
});

test('mobile: same journey through the bottom bar', async ({ page }) => {
  const errors = watchErrors(page);
  await fresh(page);
  await upload(page);
  const bottom = page.locator('nav.bottom');
  await expect(bottom).toBeVisible();
  await expectNoHorizontalScroll(page);
  await bottom.getByText('Checks').click();
  await expect(page.getByRole('heading', { name: 'Safety checks', level: 1 })).toBeVisible();
  await expectNoHorizontalScroll(page);
  await page.getByRole('group', { name: 'Detail level' }).getByRole('button', { name: 'Expert' }).click();
  await bottom.getByText('More').click();
  await page.locator('.sheet-body').getByText('Functions').click();
  await openFunction(page, 'main');
  await expectNoHorizontalScroll(page);
  await graphAndBack(page);
  await rename(page, 'main_mobile');
  await expectNoHorizontalScroll(page);
  expect(errors).toEqual([]);
});
