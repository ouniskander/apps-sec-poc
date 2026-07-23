import { Component, Input, OnChanges, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { AccountService, Transaction } from '../accounts/account.service';

@Component({
  selector: 'app-transactions',
  standalone: true,
  imports: [CommonModule],
  template: `
    <h2>Transactions for account {{ accountId }}</h2>
    <ul>
      <!-- TOPIC 04 FIX (A03): escaped interpolation. The description is rendered as
           text, so an onerror payload is shown literally and cannot execute. -->
      <li *ngFor="let t of transactions()">
        <span>{{ t.description }}</span>
        — {{ t.amount | number: '1.2-2' }} ({{ t.direction }})
      </li>
    </ul>
  `,
})
export class TransactionsComponent implements OnChanges {
  private accountService = inject(AccountService);

  @Input() accountId = 1001;
  transactions = signal<Transaction[]>([]);

  ngOnChanges(): void {
    this.accountService.accountDetail(this.accountId).subscribe({
      next: (detail) => this.transactions.set(detail.transactions),
    });
  }
}
