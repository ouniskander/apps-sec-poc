import { Component, EventEmitter, Output, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AccountService } from '../accounts/account.service';

@Component({
  selector: 'app-transfer',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <h2>Transfer money</h2>
    <form (ngSubmit)="submit()">
      <label>From account <input type="number" [(ngModel)]="fromAccountId" name="from" required /></label>
      <label>To account <input type="number" [(ngModel)]="toAccountId" name="to" required /></label>
      <label>Amount <input type="number" step="0.01" [(ngModel)]="amount" name="amount" required /></label>
      <label>Description <input type="text" [(ngModel)]="description" name="description" /></label>
      <button type="submit">Send</button>
    </form>
    <p *ngIf="status()" [style.color]="status().startsWith('Error') ? 'crimson' : 'green'">{{ status() }}</p>
  `,
  styles: [`form { display: grid; gap: .5rem; max-width: 22rem } label { display: grid }`],
})
export class TransferComponent {
  private accountService = inject(AccountService);

  @Output() completed = new EventEmitter<void>();

  fromAccountId = 1001;
  toAccountId = 2002;
  amount = 10;
  description = '';
  status = signal('');

  submit(): void {
    this.status.set('');
    this.accountService
      .transfer({
        fromAccountId: this.fromAccountId,
        toAccountId: this.toAccountId,
        amount: this.amount,
        description: this.description,
      })
      .subscribe({
        next: () => {
          this.status.set('Transfer sent');
          this.completed.emit();
        },
        error: (err) => this.status.set(`Error: ${err.status} ${err.statusText}`),
      });
  }
}
