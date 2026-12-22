import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { LandingPage } from '../pages/LandingPage';
import { SeverityBadge } from '../components/SeverityBadge';

describe('CyberShield AI Frontend Components', () => {
  it('renders LandingPage with defensive SOC messaging', () => {
    render(
      <MemoryRouter>
        <LandingPage />
      </MemoryRouter>
    );
    expect(screen.getByText(/CyberShield AI/i)).toBeInTheDocument();
    expect(screen.getByText(/Defensive SOC & Authorized Telemetry Platform/i)).toBeInTheDocument();
    expect(screen.getByText(/Launch SOC Console/i)).toBeInTheDocument();
  });

  it('renders SeverityBadge for Critical and Resolved states', () => {
    const { rerender } = render(<SeverityBadge value="Critical" />);
    expect(screen.getByText('Critical')).toHaveClass('text-red-400');

    rerender(<SeverityBadge value="Resolved" />);
    expect(screen.getByText('Resolved')).toHaveClass('text-emerald-400');
  });
});
