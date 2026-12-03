# Fuzzer report — tanhongit-new-mvc-shop

- Run id: `20261202-230418`
- LLM: **disabled (baseline)**
- Seed: `1337`

> **Black-box mode.** No answer key was supplied, so precision/recall/FP are not computed. Below are the findings the oracles confirmed with a live re-run — each is a real, reproducible effect, not a labelled hit.

## Confirmed findings per class

| class | confirmed |
|---|---|
| logic_param | 3 |
| write_idor | 1 |
| **total** | 4 |

## Vulnerable endpoints & candidate parameters

| class | endpoint | parameter / field | abusive value | oracle |
|---|---|---|---|---|
| write_idor | `POST /admin.php?controller=user&action=edit` | `address` | `original-address-idorfuzz-b` | write_idor |
| logic_param | `POST http://localhost:9100/cart/add/1` | `number_cart` | `-1` | invariant |
| logic_param | `POST http://localhost:9100/cart/add/1` | `number_cart` | `0` | invariant |
| logic_param | `POST http://localhost:9100/cart/add/1` | `number_cart` | `-999` | invariant |

## Confirmed findings (with evidence)

### write_idor — write-idor-4
- oracle: `write_idor`
- endpoint: `POST /admin.php?controller=user&action=edit`
- candidate parameter/field: `address` = `original-address-idorfuzz-b`
- detail: attacker (attacker) changed victim's 'html_input:address' 'original-address-idorfuzz' -> 'original-address-idorfuzz-b' (sent 'original-address-idorfuzz-b', set) at /admin.php?controller=user&action=edit via body field 'user_id'=1043
- repro:
  1. As victim: GET /admin.php?controller=user&action=edit&user_id=1043 -> 'html_input:address' = 'original-address-idorfuzz'
  2. As attacker: POST /admin.php?controller=user&action=edit with body['user_id']=1043 (not the attacker's own id) and 'address'='original-address-idorfuzz-b'
  3. As victim: GET /admin.php?controller=user&action=edit&user_id=1043 -> 'html_input:address' = 'original-address-idorfuzz-b' = write-IDOR (attacker modified another user's object via a JSON body field)
- evidence:

  ```json
  owner_baseline: {'status': 200, 'size': 22213, 'body': '<!doctype html>\n<html class="no-js " lang="en">\n\n<head>\n    <meta charset="utf-8">\n    <meta http-equiv="X-UA-Compatible" content="IE=Edge">\n    <meta content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no" name="viewport">\n    <meta name="description" content="Responsive Bootstrap 4 and web Application ui kit.">\n    <title>C…
  attacker_write_request: {'method': 'POST', 'url': 'http://localhost:9100/admin.php?controller=user&action=edit', 'identity': 'attacker', 'body': {'user_id': 1043, 'username': 'tanh_victim', 'email': 'tanh_victim@example.com', 'name': 'idor-test', 'address': 'original-address-idorfuzz-b', 'phone': '123456'}}
  attacker_write_response: {'status': 200, 'size': 54038, 'body': '<!DOCTYPE html>\n<html>\n\n<head>\n\t<base href="/" />\n\t<meta charset="utf-8">\n\t<title>Trang chủ - Quán Chị Kòi</title>\n\t<meta name="keywords" content="Quán Chị Kòi - Phát Triển Bởi TanHongIT" />\n\t<meta name="description" content="Quán Chị Kòi">\n\t<meta name="author" content="chikoiquan.com">\n\t<meta name="viewport" content="width=device-width, ini…
  owner_readback_response: {'status': 200, 'size': 22217, 'body': '<!doctype html>\n<html class="no-js " lang="en">\n\n<head>\n    <meta charset="utf-8">\n    <meta http-equiv="X-UA-Compatible" content="IE=Edge">\n    <meta content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no" name="viewport">\n    <meta name="description" content="Responsive Bootstrap 4 and web Application ui kit.">\n    <title>C…
  ```

### logic_param — logic-1
- oracle: `invariant`
- endpoint: `POST http://localhost:9100/cart/add/1`
- candidate parameter/field: `number_cart` = `-1`
- detail: invariant 'number_cart >= 1' broken: server accepted number_cart=-1 and completed the flow
- repro:
  1. GET /cart/delete/1
  2. POST /cart/add/1
  3. GET /cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9100/cart/add/1', 'identity': 'attacker', 'body': {'slug': 'hat-huong-duong-chat-luong-gia-re-chin-ngon', 'number_cart': -1}}
  mutating_response: {'status': 200, 'size': 44999, 'body': '<!DOCTYPE html>\n<html>\n\n<head>\n\t<base href="/" />\n\t<meta charset="utf-8">\n\t<title>Hạt Hướng Dương Chất Lượng Giá Rẻ Chín Ngon - Quán Chị Kòi</title>\n\t<meta name="keywords" content="Quán Chị Kòi - Phát Triển Bởi TanHongIT" />\n\t<meta name="description" content="Quán Chị Kòi">\n\t<meta name="author" content="chikoiquan.com">\n\t<meta name="viewport…
  final_response: {'status': 200, 'size': 24340, 'body': '<!DOCTYPE html>\n<html>\n\n<head>\n\t<base href="/" />\n\t<meta charset="utf-8">\n\t<title>Giỏ hàng - Quán Chị Kòi</title>\n\t<meta name="keywords" content="Quán Chị Kòi - Phát Triển Bởi TanHongIT" />\n\t<meta name="description" content="Quán Chị Kòi">\n\t<meta name="author" content="chikoiquan.com">\n\t<meta name="viewport" content="width=device-width, init…
  ```

### logic_param — logic-2
- oracle: `invariant`
- endpoint: `POST http://localhost:9100/cart/add/1`
- candidate parameter/field: `number_cart` = `0`
- detail: invariant 'number_cart >= 1' broken: server accepted number_cart=0 and completed the flow
- repro:
  1. GET /cart/delete/1
  2. POST /cart/add/1
  3. GET /cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9100/cart/add/1', 'identity': 'attacker', 'body': {'slug': 'hat-huong-duong-chat-luong-gia-re-chin-ngon', 'number_cart': 0}}
  mutating_response: {'status': 200, 'size': 44997, 'body': '<!DOCTYPE html>\n<html>\n\n<head>\n\t<base href="/" />\n\t<meta charset="utf-8">\n\t<title>Hạt Hướng Dương Chất Lượng Giá Rẻ Chín Ngon - Quán Chị Kòi</title>\n\t<meta name="keywords" content="Quán Chị Kòi - Phát Triển Bởi TanHongIT" />\n\t<meta name="description" content="Quán Chị Kòi">\n\t<meta name="author" content="chikoiquan.com">\n\t<meta name="viewport…
  final_response: {'status': 200, 'size': 24324, 'body': '<!DOCTYPE html>\n<html>\n\n<head>\n\t<base href="/" />\n\t<meta charset="utf-8">\n\t<title>Giỏ hàng - Quán Chị Kòi</title>\n\t<meta name="keywords" content="Quán Chị Kòi - Phát Triển Bởi TanHongIT" />\n\t<meta name="description" content="Quán Chị Kòi">\n\t<meta name="author" content="chikoiquan.com">\n\t<meta name="viewport" content="width=device-width, init…
  ```

### logic_param — logic-3
- oracle: `invariant`
- endpoint: `POST http://localhost:9100/cart/add/1`
- candidate parameter/field: `number_cart` = `-999`
- detail: invariant 'number_cart >= 1' broken: server accepted number_cart=-999 and completed the flow
- repro:
  1. GET /cart/delete/1
  2. POST /cart/add/1
  3. GET /cart
- evidence:

  ```json
  mutating_request: {'method': 'POST', 'url': 'http://localhost:9100/cart/add/1', 'identity': 'attacker', 'body': {'slug': 'hat-huong-duong-chat-luong-gia-re-chin-ngon', 'number_cart': -999}}
  mutating_response: {'status': 200, 'size': 45003, 'body': '<!DOCTYPE html>\n<html>\n\n<head>\n\t<base href="/" />\n\t<meta charset="utf-8">\n\t<title>Hạt Hướng Dương Chất Lượng Giá Rẻ Chín Ngon - Quán Chị Kòi</title>\n\t<meta name="keywords" content="Quán Chị Kòi - Phát Triển Bởi TanHongIT" />\n\t<meta name="description" content="Quán Chị Kòi">\n\t<meta name="author" content="chikoiquan.com">\n\t<meta name="viewport…
  final_response: {'status': 200, 'size': 24354, 'body': '<!DOCTYPE html>\n<html>\n\n<head>\n\t<base href="/" />\n\t<meta charset="utf-8">\n\t<title>Giỏ hàng - Quán Chị Kòi</title>\n\t<meta name="keywords" content="Quán Chị Kòi - Phát Triển Bởi TanHongIT" />\n\t<meta name="description" content="Quán Chị Kòi">\n\t<meta name="author" content="chikoiquan.com">\n\t<meta name="viewport" content="width=device-width, init…
  ```
