# smb_connect_plus

[English](README.md) | 简体中文

由 [PhotoArk](https://github.com/photo-ark) 组织维护。

`smb_connect_plus` 是一个高性能原生 Dart SMB/CIFS 客户端，基于
[vadia/smb_connect](https://github.com/vadia/smb_connect) 维护，
初始代码来自 SMB3 开放贡献 [PR #11](https://github.com/vadia/smb_connect/pull/11)
的 `c016cca` 提交。

支持 SMB 1.0、SMB 2.0/2.1、SMB 3.0/3.0.2 和 SMB 3.1.1，
包括服务器协商启用的 SMB3 加密。SMB2/3 文件传输使用有界流水线和服务器
credit 配额管理来提高吞吐。

## 安装

当前预发布版本通过 Git 分发，尚未启用 pub.dev 发布。
加入以下依赖后运行 `dart pub get` 或 `flutter pub get`：

```yaml
dependencies:
  smb_connect_plus:
    git:
      url: https://github.com/photo-ark/smb-connect-plus.git
      ref: main
```

示例跟随预发布开发分支。需要可重复构建时，请在克隆后将 `main` 替换为
该仓库的完整提交 SHA。PhotoArk 应用在自己的依赖声明中固定确切提交。

## 兼容性

- Dart >=3.3.0 <4.0.0；支持 Android、iOS、macOS、Linux 和 Windows 上的原生
  Dart/Flutter。由于使用 `dart:io`，不支持 Flutter Web。
- SMB1 用于兼容旧设备；建议优先使用 SMB2/3 和可信网络。
- SMB3 加密取决于协商结果与服务器配置。需要强制加密时，在服务器设置
  `smb encrypt = required`。
- CI 配置覆盖最低支持的 Dart 次版本系列和 stable；真实服务器检查覆盖 SMB 2.1
  和 SMB 3.1.1，详见[服务器测试（英文）](doc/testing.md)。平台支持不代表每种
  操作系统与 NAS 组合均已通过认证。

## 最小示例

```dart
import 'package:smb_connect_plus/smb_connect_plus.dart';

final connection = await SmbConnect.connectAuth(
  host: '192.168.1.100',
  domain: '',
  username: 'user',
  password: 'password',
  // 默认使用 SMB311，仅在兼容旧服务器时改为 SMB210。
  maxDialect: DialectVersion.SMB311,
);

try {
  final file = await connection.file('/photos/example.jpg');
  final reader = await connection.openRead(file);
  await for (final chunk in reader) {
    // 消费数据流，也可以将它写入文件。
    print('received ${chunk.length} bytes');
  }
} finally {
  await connection.close();
}
```

公共入口为 [`lib/smb_connect_plus.dart`](lib/smb_connect_plus.dart)；
兼容入口 [`lib/smb_connect.dart`](lib/smb_connect.dart) 保留上游 API 的使用方式。

## 开发与测试

在仓库根目录运行：

```sh
dart pub get
dart analyze
dart test
dart run benchmark/smb_benchmark.dart --fake
```

`--fake` 性能测试不需要 NAS，也不能代表真实 NAS 性能。
真实 SMB 性能测试需要主动启用，见[性能测试说明（英文）](benchmark/README.md)。

## 参与贡献

开发环境、验证要求、跨仓库协作和 PR 提交流程见组织的
[贡献指南](https://github.com/photo-ark/.github/blob/main/CONTRIBUTING.zh-CN.md)。

## 来源与许可证

协议实现来源于 `vadia/smb_connect` 和 `omp-llc` 的 SMB3 贡献。
[LICENSE](LICENSE) 与 [AUTHORS.md](AUTHORS.md) 保留原始版权及 Apache-2.0 条款。
本项目的修改记录见 [CHANGES.md（英文）](CHANGES.md)。
