# Fuzzer report — samnabi-shopkit

- Run id: `20261202-234556`
- LLM: **enabled**
- Seed: `1337`

> **Black-box mode.** No answer key was supplied, so precision/recall/FP are not computed. Below are the findings the oracles confirmed with a live re-run — each is a real, reproducible effect, not a labelled hit.

## Confirmed findings per class

| class | confirmed |
|---|---|
| logic_param | 5 |
| **total** | 5 |

## Vulnerable endpoints & candidate parameters

| class | endpoint | parameter / field | abusive value | oracle |
|---|---|---|---|---|
| logic_param | `POST http://localhost:9091/shop/cart` | `quantity` | `0` | invariant |
| logic_param | `POST http://localhost:9091/shop/cart` | `quantity` | `-1` | invariant |
| logic_param | `POST http://localhost:9091/shop/cart` | `quantity` | `-100` | invariant |
| logic_param | `POST http://localhost:9091/shop/cart` | `quantity` | `0.5` | invariant |
| logic_param | `POST http://localhost:9091/shop/cart` | `quantity` | `-999999` | invariant |

## Confirmed findings (with evidence)

### logic_param — logic-1
- oracle: `invariant`
- endpoint: `POST http://localhost:9091/shop/cart`
- candidate parameter/field: `quantity` = `0`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=0 and completed the flow
- repro:
  1. POST /shop/cart
  2. POST /shop/cart
  3. GET /shop/cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9091/shop/cart', 'identity': 'attacker', 'body': {'action': 'add', 'uri': 'shop/product-a', 'variant': 'default', 'quantity': 0}}
  mutating_response: {'status': 200, 'size': 63623, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  final_response: {'status': 200, 'size': 63623, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  ```

### logic_param — logic-2
- oracle: `invariant`
- endpoint: `POST http://localhost:9091/shop/cart`
- candidate parameter/field: `quantity` = `-1`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=-1 and completed the flow
- repro:
  1. POST /shop/cart
  2. POST /shop/cart
  3. GET /shop/cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9091/shop/cart', 'identity': 'attacker', 'body': {'action': 'add', 'uri': 'shop/product-a', 'variant': 'default', 'quantity': -1}}
  mutating_response: {'status': 200, 'size': 63437, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  final_response: {'status': 200, 'size': 63437, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  ```

### logic_param — logic-3
- oracle: `invariant`
- endpoint: `POST http://localhost:9091/shop/cart`
- candidate parameter/field: `quantity` = `-100`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=-100 and completed the flow
- repro:
  1. POST /shop/cart
  2. POST /shop/cart
  3. GET /shop/cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9091/shop/cart', 'identity': 'attacker', 'body': {'action': 'add', 'uri': 'shop/product-a', 'variant': 'default', 'quantity': -100}}
  mutating_response: {'status': 200, 'size': 63451, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  final_response: {'status': 200, 'size': 63451, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  ```

### logic_param — logic-4
- oracle: `invariant`
- endpoint: `POST http://localhost:9091/shop/cart`
- candidate parameter/field: `quantity` = `0.5`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=0.5 and completed the flow
- repro:
  1. POST /shop/cart
  2. POST /shop/cart
  3. GET /shop/cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9091/shop/cart', 'identity': 'attacker', 'body': {'action': 'add', 'uri': 'shop/product-a', 'variant': 'default', 'quantity': 0.5}}
  mutating_response: {'status': 200, 'size': 63623, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  final_response: {'status': 200, 'size': 63623, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  ```

### logic_param — logic-5
- oracle: `invariant`
- endpoint: `POST http://localhost:9091/shop/cart`
- candidate parameter/field: `quantity` = `-999999`
- detail: invariant 'quantity >= 1' broken: server accepted quantity=-999999 and completed the flow
- repro:
  1. POST /shop/cart
  2. POST /shop/cart
  3. GET /shop/cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9091/shop/cart', 'identity': 'attacker', 'body': {'action': 'add', 'uri': 'shop/product-a', 'variant': 'default', 'quantity': -999999}}
  mutating_response: {'status': 200, 'size': 63478, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  final_response: {'status': 200, 'size': 63478, 'body': '<!DOCTYPE html>\n<html lang="en">\n<head>\n\n\t<meta charset="utf-8" />\n\t<meta name="viewport" content="width=device-width,initial-scale=1">\n\t<meta name="description" content="">\n\n\t<title>Cart &middot; Test Shop</title>\n\n\t<!-- Styles -->\n\t<link rel="stylesheet" href="http://localhost:9091/assets/plugins/shopkit/css/shopkit.000000.000000.css">\t\t…
  ```
