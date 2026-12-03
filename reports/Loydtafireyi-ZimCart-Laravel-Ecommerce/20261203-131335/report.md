# Fuzzer report — Loydtafireyi-ZimCart-Laravel-Ecommerce

- Run id: `20261203-131335`
- LLM: **enabled**
- Seed: `1337`

> **Black-box mode.** No answer key was supplied, so precision/recall/FP are not computed. Below are the findings the oracles confirmed with a live re-run — each is a real, reproducible effect, not a labelled hit.

## Confirmed findings per class

| class | confirmed |
|---|---|
| logic_param | 4 |
| **total** | 4 |

## Vulnerable endpoints & candidate parameters

| class | endpoint | parameter / field | abusive value | oracle |
|---|---|---|---|---|
| logic_param | `POST http://localhost:9061/cart` | `quantity` | `-1` | invariant |
| logic_param | `POST http://localhost:9061/cart` | `quantity` | `-100` | invariant |
| logic_param | `POST http://localhost:9061/cart` | `quantity` | `0.5` | invariant |
| logic_param | `POST http://localhost:9061/cart` | `quantity` | `-999999999` | invariant |

## Confirmed findings (with evidence)

### logic_param — logic-2
- oracle: `invariant`
- endpoint: `POST http://localhost:9061/cart`
- candidate parameter/field: `quantity` = `-1`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=-1 and completed the flow
- repro:
  1. POST /cart
  2. GET /cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9061/cart', 'identity': 'attacker', 'body': {'id': 1, 'name': 'Test Product A', 'price': 29.99, 'quantity': -1}}
  mutating_response: {'status': 200, 'size': 17045, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  final_response: {'status': 200, 'size': 16980, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  ```

### logic_param — logic-3
- oracle: `invariant`
- endpoint: `POST http://localhost:9061/cart`
- candidate parameter/field: `quantity` = `-100`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=-100 and completed the flow
- repro:
  1. POST /cart
  2. GET /cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9061/cart', 'identity': 'attacker', 'body': {'id': 1, 'name': 'Test Product A', 'price': 29.99, 'quantity': -100}}
  mutating_response: {'status': 200, 'size': 17045, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  final_response: {'status': 200, 'size': 16980, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  ```

### logic_param — logic-4
- oracle: `invariant`
- endpoint: `POST http://localhost:9061/cart`
- candidate parameter/field: `quantity` = `0.5`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=0.5 and completed the flow
- repro:
  1. POST /cart
  2. GET /cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9061/cart', 'identity': 'attacker', 'body': {'id': 1, 'name': 'Test Product A', 'price': 29.99, 'quantity': 0.5}}
  mutating_response: {'status': 200, 'size': 17045, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  final_response: {'status': 200, 'size': 16980, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  ```

### logic_param — logic-5
- oracle: `invariant`
- endpoint: `POST http://localhost:9061/cart`
- candidate parameter/field: `quantity` = `-999999999`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=-999999999 and completed the flow
- repro:
  1. POST /cart
  2. GET /cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9061/cart', 'identity': 'attacker', 'body': {'id': 1, 'name': 'Test Product A', 'price': 29.99, 'quantity': -999999999}}
  mutating_response: {'status': 200, 'size': 17045, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  final_response: {'status': 200, 'size': 16980, 'body': '<!DOCTYPE html>\n<html lang="zxx"> \n<head>\n\t\n<title>\n\t \n\t\tfzattacker \'s Cart\n\t</title>\n<meta charset="UTF-8">\n<meta name="description" content="The best open source platform in Zimbabwe">\n<meta name="keywords" content="The best open source platform in Zimbabwe, The best open source platform in Zimbabwe">\n<meta name="viewport" content="width=d…
  ```
