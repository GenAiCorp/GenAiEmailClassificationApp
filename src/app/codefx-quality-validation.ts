/**
 * CodeFx PR scan validation fixture.
 *
 * Intentionally contains 10 static-analysis findings:
 *   - 3 code smells
 *   - 4 maintainability / complexity issues
 *   - 3 security vulnerabilities
 *
 * Do not use this file in production. It is designed only for scanner testing.
 */

type User = {
  id: number;
  name: string;
  role: string;
  active: boolean;
};

type Order = {
  id: number;
  userId: number;
  total: number;
  status: string;
};

export class CodeFxScanFixture {
  // FINDING 1 — Code smell: unused variable.
  private readonly debugLabel = "CodeFx test fixture";

  // FINDING 2 — Code smell: duplicated logic (see getUserDisplayName).
  getCustomerDisplayName(user: User): string {
    return user.name.trim().toLowerCase();
  }

  getUserDisplayName(user: User): string {
    return user.name.trim().toLowerCase();
  }

  // FINDING 3 — Code smell: magic numbers.
  calculateDiscount(total: number): number {
    if (total > 10000) {
      return total * 0.17;
    }
    if (total > 5000) {
      return total * 0.09;
    }
    return total * 0.02;
  }

  // FINDING 4 — Complexity: deeply nested conditionals / high cyclomatic complexity.
  getOrderDecision(user: User, order: Order, isHoliday: boolean, isPriority: boolean): string {
    if (user.active) {
      if (user.role === "admin") {
        if (order.total > 0) {
          if (order.status !== "cancelled") {
            if (isHoliday) {
              if (isPriority) {
                return "priority-holiday-admin";
              } else {
                return "holiday-admin";
              }
            } else if (isPriority) {
              return "priority-admin";
            } else {
              return "admin";
            }
          } else {
            return "cancelled";
          }
        } else {
          return "invalid-total";
        }
      } else if (user.role === "member") {
        if (order.total > 500) {
          return isPriority ? "priority-member" : "member";
        }
        return "small-member-order";
      }
    }
    return "not-eligible";
  }

  // FINDING 5 — Complexity / maintainability: long method with many branches and responsibilities.
  buildOrderSummary(
    user: User,
    orders: Order[],
    includeCancelled: boolean,
    includeZeroValue: boolean,
    currency: string,
    showUserDetails: boolean
  ): string {
    let output = "";
    let count = 0;
    let total = 0;

    if (showUserDetails) {
      output += `User: ${user.name} (${user.id})\n`;
      output += `Role: ${user.role}\n`;
      output += `Active: ${user.active}\n`;
    }

    for (const order of orders) {
      if (!includeCancelled && order.status === "cancelled") {
        continue;
      }
      if (!includeZeroValue && order.total === 0) {
        continue;
      }

      count++;
      total += order.total;

      if (order.status === "pending") {
        output += `Order ${order.id}: pending, ${currency}${order.total}\n`;
      } else if (order.status === "paid") {
        output += `Order ${order.id}: paid, ${currency}${order.total}\n`;
      } else if (order.status === "shipped") {
        output += `Order ${order.id}: shipped, ${currency}${order.total}\n`;
      } else if (order.status === "cancelled") {
        output += `Order ${order.id}: cancelled, ${currency}${order.total}\n`;
      } else {
        output += `Order ${order.id}: ${order.status}, ${currency}${order.total}\n`;
      }
    }

    output += `Count: ${count}\n`;
    output += `Total: ${currency}${total}\n`;

    if (total > 10000) {
      output += "Segment: enterprise\n";
    } else if (total > 5000) {
      output += "Segment: growth\n";
    } else if (total > 1000) {
      output += "Segment: standard\n";
    } else {
      output += "Segment: starter\n";
    }

    return output;
  }

  // FINDING 6 — Complexity: excessive boolean branching.
  canProcessOrder(user: User, order: Order, region: string, maintenanceMode: boolean): boolean {
    return (
      user.active &&
      (user.role === "admin" || user.role === "member") &&
      order.total > 0 &&
      order.status !== "cancelled" &&
      (region === "IN" || region === "US" || region === "UK") &&
      !maintenanceMode
    );
  }

  // FINDING 7 — Code issue: unsafe non-null assertion can throw at runtime.
  getPrimaryOrderTotal(orders: Order[]): number {
    const primaryOrder = orders.find((order) => order.status === "primary");
    return primaryOrder!.total;
  }

  // FINDING 8 — Security: SQL injection through string concatenation.
  // Scanner should flag untrusted input interpolated into a SQL query.
  buildUserLookupQuery(userName: string): string {
    return "SELECT id, name, role FROM Users WHERE name = '" + userName + "'";
  }

  // FINDING 9 — Security: DOM-based XSS through assigning untrusted input to innerHTML.
  renderUserComment(container: HTMLElement, commentFromRequest: string): void {
    container.innerHTML = commentFromRequest;
  }

  // FINDING 10 — Security: dynamic code execution from externally controlled input.
  evaluateRule(ruleFromRequest: string): unknown {
    return eval(ruleFromRequest);
  }
}
