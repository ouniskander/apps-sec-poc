import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Account, AccountService } from './account.service';

@Component({
  selector: 'app-accounts',
  standalone: true,
  imports: [CommonModule],
  template: `
    <h2>My accounts</h2>
    <p *ngIf="error()" style="color: crimson">{{ error() }}</p>
    <table *ngIf="accounts().length">
      <tr><th>Id</th><th>IBAN</th><th>Balance</th></tr>
      <tr *ngFor="let a of accounts()">
        <td>{{ a.id }}</td>
        <td>{{ a.iban }}</td>
        <td>{{ a.balance | number: '1.2-2' }} &euro;</td>
      </tr>
    </table>
  `,
})
export class AccountsComponent implements OnInit {
  private accountService = inject(AccountService);

  accounts = signal<Account[]>([]);
  error = signal('');

  ngOnInit(): void {
    this.reload();
  }

  reload(): void {
    this.accountService.list().subscribe({
      next: (accounts) => this.accounts.set(accounts),
      error: (err) => this.error.set(`Could not load accounts: ${err.status}`),
    });
  }
}
