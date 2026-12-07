# pairwise-invite-link-permission

## 领域

应用开发

## 主题

邀请链接与成员权限

## 说明

有效期按时钟、名额按原子、移除按失效。

## 目录

- `fullstack/__init__.py`
- `fullstack/invite.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_invite.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
