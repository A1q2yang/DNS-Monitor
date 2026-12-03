"""Validated configuration models used by the API and command line."""

import ipaddress
import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def normalize_domain(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    if not value or any(c in value for c in "/:@?#\\\r\n\x00"):
        raise ValueError("请输入域名，不包含协议、端口或路径")
    try:
        value = value.encode("idna").decode("ascii")
        ipaddress.ip_address(value)
    except UnicodeError as exc:
        raise ValueError("域名格式不正确") from exc
    except ValueError:
        pass
    else:
        raise ValueError("监控目标必须是域名，不能直接填写 IP")
    labels = value.split(".")
    if len(value) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("域名格式不正确")
    return value


class PageChecks(BaseModel):
    model_config = ConfigDict(extra="forbid")
    strategy: Literal["auto", "identity", "baseline", "availability"] = "auto"
    element: str = Field(default="", max_length=128)
    ignore: str = Field(default="", max_length=128)
    description: str = Field(default="", max_length=300)
    canonical_path: str = Field(default="", max_length=500)
    form_path: str = Field(default="", max_length=500)
    form_method: Literal["get", "post"] = "post"
    script_host: str = Field(default="", max_length=253)

    @field_validator("element", "ignore")
    @classmethod
    def selector(cls, value):
        if value and not re.fullmatch(r"(?:[a-z][a-z0-9-]*)?#[A-Za-z_][A-Za-z0-9_:-]*", value):
            raise ValueError("请输入 #id 或 标签#id")
        return value

    @field_validator("canonical_path", "form_path")
    @classmethod
    def same_origin_path(cls, value):
        if value and (not value.startswith("/") or value.startswith("//") or
                      any(ord(c) <= 32 or c in "?#" or c == chr(92) for c in value)):
            raise ValueError("请输入同源路径，以 / 开头，不含查询参数或片段")
        return value

    @field_validator("script_host")
    @classmethod
    def host(cls, value):
        return normalize_domain(value) if value else ""


class TargetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str
    interval_seconds: int = Field(default=300, ge=30, le=86400)
    https_path: str = Field(default="/", max_length=2048)
    page_checks: PageChecks = Field(default_factory=PageChecks)
    expected_title: str = Field(default="", max_length=500)
    expected_text: str = Field(default="", max_length=2000)
    allowed_redirect_hosts: list[str] = Field(default_factory=list, max_length=20)
    allow_private: bool = False
    enabled: bool = True
    content_similarity: float = Field(default=0.65, ge=0.1, le=1.0)
    content_mode: str = "auto"
    strict_assets: bool = True
    text_similarity: float = Field(default=0.85, ge=0.5, le=1.0)
    structure_similarity: float = Field(default=0.90, ge=0.5, le=1.0)
    request_timeout: int = Field(default=10, ge=3, le=30)
    ip_families: str = "auto"
    official_ranges: str = ""

    @field_validator("domain")
    @classmethod
    def domain_valid(cls, value: str) -> str:
        return normalize_domain(value)

    @field_validator("official_ranges")
    @classmethod
    def official_ranges_valid(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"", "microsoft365"}:
            raise ValueError("官方地址段来源必须为空或 microsoft365")
        return value

    @field_validator("ip_families")
    @classmethod
    def ip_families_valid(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"auto", "ipv4", "ipv6"}:
            raise ValueError("地址族必须为 auto、ipv4 或 ipv6")
        return value

    @field_validator("content_mode")
    @classmethod
    def content_mode_valid(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"auto", "html", "text", "redirect"}:
            raise ValueError("内容检测模式必须为 auto、html、text 或 redirect")
        return value

    @field_validator("https_path")
    @classmethod
    def path_valid(cls, value: str) -> str:
        if not value.startswith("/") or value.startswith("//") or any(ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value or "#" in value:
            raise ValueError("HTTPS 路径须以单个 / 开头，不能含控制字符")
        try:
            value.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("路径中的中文请先进行 URL 编码") from exc
        return value

    @field_validator("allowed_redirect_hosts")
    @classmethod
    def hosts_valid(cls, values: list[str]) -> list[str]:
        return sorted(set(normalize_domain(value) for value in values))


class ResolverInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    address: str
    port: int = Field(default=53, ge=1, le=65535)
    role: str = "monitored"
    transport: str = "udp"
    doh_url: str = Field(default="", max_length=2048)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def name_valid(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(c) < 32 for c in value):
            raise ValueError("请输入 DNS 名称")
        return value

    @field_validator("address")
    @classmethod
    def address_valid(cls, value: str) -> str:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("DNS 地址必须是固定 IPv4 或 IPv6 地址") from exc
        if address.is_unspecified or address.is_multicast or address.is_link_local or "%" in value:
            raise ValueError("DNS 地址不能是未指定、多播或链路本地地址")
        # Loopback is allowed here for a local recursive DNS; web probes forbid it.
        return str(address)

    @model_validator(mode="after")
    def resolver_valid(self) -> "ResolverInput":
        if self.role not in {"monitored", "reference"}:
            raise ValueError("DNS 角色必须为 monitored 或 reference")
        if self.transport not in {"udp", "tcp", "doh"}:
            raise ValueError("传输协议必须为 UDP、TCP 或 DoH")
        if self.role == "reference" and self.transport != "doh":
            raise ValueError("参照 DNS 必须使用经过证书验证的 DoH")
        if self.transport == "doh":
            parts = urlsplit(self.doh_url)
            if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.fragment:
                raise ValueError("DoH URL 必须为无凭据的 HTTPS 地址")
            if parts.port not in {None, 443}:
                raise ValueError("DoH 仅支持 HTTPS 443 端口")
            normalize_domain(parts.hostname)
            if any(ord(c) < 32 or ord(c) == 127 for c in self.doh_url) or "\\" in self.doh_url:
                raise ValueError("DoH URL 不能含控制字符或反斜杠")
            if not ipaddress.ip_address(self.address).is_global:
                raise ValueError("参照 DoH 的固定引导 IP 必须是公网地址")
        return self


class BaselineSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    observation_id: int = Field(gt=0)
    ip: str

    @field_validator("ip")
    @classmethod
    def ip_valid(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))


class BaselineApproval(BaselineSelection):
    expires_days: int = Field(default=90, ge=1, le=365)


class BaselineBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    observation_ids: list[int] = Field(default_factory=list, max_length=100)
    addresses: list[BaselineSelection] = Field(default_factory=list, max_length=100)
    expires_days: int = Field(default=90, ge=1, le=365)

    @model_validator(mode="after")
    def exactly_one_selection(self):
        if bool(self.observation_ids) == bool(self.addresses):
            raise ValueError("请选择解析记录或具体地址")
        return self


class AlertAcknowledgement(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_severity: str | None = None


class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=10, max_length=256)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=10, max_length=256)
    role: str = "viewer"
    enabled: bool = True

    @field_validator("username")
    @classmethod
    def username_valid(cls, value: str) -> str:
        from .security import normalize_username
        return normalize_username(value)

    @field_validator("role")
    @classmethod
    def user_role_valid(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"admin", "viewer"}:
            raise ValueError("用户角色必须为 admin 或 viewer")
        return value


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str | None = None
    enabled: bool | None = None
    password: str | None = Field(default=None, min_length=10, max_length=256)

    @field_validator("role")
    @classmethod
    def update_role_valid(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        if value not in {"admin", "viewer"}:
            raise ValueError("用户角色必须为 admin 或 viewer")
        return value

    @model_validator(mode="after")
    def has_change(self) -> "UserUpdate":
        if self.role is None and self.enabled is None and self.password is None:
            raise ValueError("至少提供角色、启用状态或新密码中的一项")
        return self


class SmtpSettingsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    host: str = Field(default="", max_length=255)
    port: int = Field(default=25, ge=1, le=65535)
    security: str = "starttls"
    username: str = Field(default="", max_length=255)
    sender: str = Field(default="", max_length=320)
    recipients: list[str] = Field(default_factory=list, max_length=20)
    template: str = "card"
    min_severity: str = "low"

    @field_validator("host")
    @classmethod
    def host_valid(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        if any(ord(char) < 33 or char in "/\\?#@:" for char in value):
            raise ValueError("SMTP 主机只能是主机名或 IP，不含协议和路径")
        try:
            value.encode("idna")
        except UnicodeError as exc:
            raise ValueError("SMTP 主机名格式不正确") from exc
        return value

    @field_validator("security")
    @classmethod
    def security_valid(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"none", "starttls", "ssl"}:
            raise ValueError("SMTP 加密方式必须为 none、starttls 或 ssl")
        return value

    @field_validator("template")
    @classmethod
    def template_valid(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"classic", "card", "compact"}:
            raise ValueError("邮件模板必须为 classic、card 或 compact")
        return value

    @field_validator("min_severity")
    @classmethod
    def severity_valid(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"low", "medium", "high", "fault"}:
            raise ValueError("邮件最低等级必须为 low、medium、high 或 fault")
        return value

    @field_validator("sender")
    @classmethod
    def sender_valid(cls, value: str) -> str:
        if not str(value or "").strip():
            return ""
        return _email_address(value, "发件人")

    @field_validator("recipients")
    @classmethod
    def recipients_valid(cls, values: list[str]) -> list[str]:
        result = sorted({_email_address(value, "收件人") for value in values if value.strip()})
        return result

    @model_validator(mode="after")
    def smtp_valid(self) -> "SmtpSettingsInput":
        if self.enabled and (not self.host or not self.sender or not self.recipients):
            raise ValueError("启用邮件告警时必须填写 SMTP 主机、发件人和至少一个收件人")
        return self


def _email_address(value: str, label: str) -> str:
    from email.utils import parseaddr

    name, address = parseaddr(str(value or "").strip())
    if not address or "@" not in address:
        raise ValueError(f"{label}邮箱格式不正确")
    if any(ord(char) < 33 for char in address) or any(ord(char) < 32 for char in name):
        raise ValueError(f"{label}邮箱包含非法控制字符")
    if name:
        return f"{name} <{address}>"
    return address
