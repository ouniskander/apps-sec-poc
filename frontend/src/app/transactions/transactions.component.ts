import { Component, Input, OnChanges, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';
import { AccountService } from '../accounts/account.service';

interface RenderedTx {
  safeDescription: SafeHtml;
  amount: number;
  direction: string;
}

@Component({
  selector: 'app-transactions',
  standalone: true,
  imports: [CommonModule],
  template: `
    <h2>Transactions for account {{ accountId }}</h2>
    <ul>
      <li *ngFor="let t of transactions()">
        <span [innerHTML]="t.safeDescription"></span>
        — {{ t.amount | number: '1.2-2' }} ({{ t.direction }})
      </li>
    </ul>
  `,
})
export class TransactionsComponent implements OnChanges {
  private accountService = inject(AccountService);
  private sanitizer = inject(DomSanitizer);

  @Input() accountId = 1001;
  transactions = signal<RenderedTx[]>([]);

  ngOnChanges(): void {
    this.accountService.accountDetail(this.accountId).subscribe({
      next: (detail) =>
        this.transactions.set(
          detail.transactions.map((t) => ({
            // TOPIC 04 (A03 XSS): bypassSecurityTrustHtml disables Angular's built-in
            // sanitizer, so an onerror payload in the description executes. This is the
            // real-world anti-pattern. The topic 04 fix removes the bypass.
            safeDescription: this.sanitizer.bypassSecurityTrustHtml(t.description),
            amount: t.amount,
            direction: t.direction,
          })),
        ),
    });
  }
}
