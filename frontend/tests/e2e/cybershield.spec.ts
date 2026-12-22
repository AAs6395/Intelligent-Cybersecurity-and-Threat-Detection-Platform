import { test, expect } from '@playwright/test';

test('end-to-end login, dashboard KPIs, and phishing detection flow', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('CyberShield AI')).toBeVisible();
  await page.getByRole('link', { name: /Launch SOC Console/i }).click();

  await expect(page.getByText('CyberShield AI Sign In')).toBeVisible();
  await page.getByRole('button', { name: /Sign In to SOC/i }).click();

  await expect(page.getByText('Security Overview Dashboard')).toBeVisible({ timeout: 15000 });
  await expect(page.getByText('Total Security Events')).toBeVisible();

  await page.getByRole('link', { name: 'Phishing Detection' }).click();
  await expect(page.getByText('Phishing Email Detection')).toBeVisible();
  await page.getByRole('button', { name: /Analyze Email Safely/i }).click();
  await expect(page.getByText(/Phishing Probability/i)).toBeVisible({ timeout: 10000 });
});
