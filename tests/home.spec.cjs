const { test, expect } = require('playwright/test');

test('home renders evidence-first hero without premature interactive demo', async ({ page }) => {
  const errors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error' && !/ERR_CONNECTION_CLOSED|ERR_ABORTED/.test(msg.text())) {
      errors.push(msg.text());
    }
  });

  await page.goto('http://127.0.0.1:4173');

  await expect(page).toHaveTitle(/MCP Auditor for AI Gateway Integrity/i);
  await expect(page.getByRole('link', { name: 'Skip to main content' })).toHaveAttribute('href', '#main');
  await expect(page.getByRole('heading', { name: /Audit AI routes before production trusts them/i })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Read the whitepaper' }).first()).toBeVisible();
  await expect(page.getByRole('link', { name: 'Read the playbook' }).first()).toBeVisible();
  await expect(page.getByRole('link', { name: 'See a sample evidence memo' })).toBeVisible();
  await expect(page.getByRole('heading', { name: /Evidence, not verdict/i })).toBeVisible();
  await expect(page.getByText('Supplier support route')).toHaveCount(0);
  await expect(page.getByRole('heading', { name: /What a gateway claim has to survive/i })).toBeVisible();
  await expect(page.getByText('Evidence first. Product surface second.')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Open the public playbook' })).toBeVisible();
  await expect(page.getByRole('heading', { name: /What Google and buyers should be able to understand quickly/i })).toBeVisible();
  await expect(page.getByText('Try a sanitized gateway claim')).toHaveCount(0);
  await expect(page.getByText('Generate evidence memo')).toHaveCount(0);
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', 'https://www.tokenauditor.ai/');
  await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', /index,follow/);
  expect(errors).toEqual([]);
});

test('aggregator integrity playbook renders as a public method page', async ({ page }) => {
  const errors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error' && !/ERR_CONNECTION_CLOSED|ERR_ABORTED/.test(msg.text())) {
      errors.push(msg.text());
    }
  });

  await page.goto('http://127.0.0.1:4173/aggregator-integrity.html');

  await expect(page).toHaveTitle(/Aggregator Integrity Playbook/i);
  await expect(page.getByRole('link', { name: 'Skip to main content' })).toHaveAttribute('href', '#main');
  await expect(page.getByRole('heading', { name: /Roadside audit is not route audit/i })).toBeVisible();
  await expect(page.getByText('Watch / Sample / Probe').first()).toBeVisible();
  await expect(page.getByRole('heading', { name: /Two audit modes, two different outputs/i })).toBeVisible();
  await expect(page.getByText('T0 metadata through T4 attestation')).toBeVisible();
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
    'href',
    'https://www.tokenauditor.ai/aggregator-integrity'
  );
  expect(errors).toEqual([]);
});
