#include "auth_ui.hpp"
#include <micula/micula.h>

namespace {
using namespace micula;

// Keep caller-supplied line breaks and directional overrides out of trusted labels.
std::wstring display(std::wstring_view value) {
    std::wstring out;
    for (wchar_t c : value) {
        if (c < 32 || (c >= 0x7f && c <= 0x9f) || (c >= 0x2028 && c <= 0x202e)
            || (c >= 0x2066 && c <= 0x2069) || c == 0x200e || c == 0x200f) {
            wchar_t escaped[8]{};
            swprintf_s(escaped, L"\\u%04X", unsigned(c));
            out += escaped;
        } else out += c;
    }
    return out;
}

struct Countdown final : Label {
    Countdown() : Label(L"", TextRole::Caption) { secondary = true; }
    micula::Want Measure(const Room& room) const override {
        return {Axis::Fixed(116), Axis::Fixed(room.spec->controlH)};
    }
};

struct ActionButton final : Button {
    using Button::Button;
    micula::Want Measure(const Room& room) const override {
        return {Axis::Fill(), Axis::Fixed(room.spec->controlH)};
    }
};

struct WarningCard final : Card {
    const bool mismatch;

    WarningCard(bool system, bool mismatch)
        : Card(mismatch ? (system ? L"系统权限请求 · 文件校验警告" : L"文件校验警告")
                        : L"系统权限请求",
               system ? L"此程序将以 LocalSystem 身份运行，可更改系统设置和文件。"
                      : L"如果无法确认文件来源，请拒绝本次请求。"),
          mismatch(mismatch) {
        icon = glyph::kWarning;
        accessibleName = text + L"。" + detail;
    }

    void Paint(const Painter& painter) override {
        // Scope the semantic colors to this card, including its glyph and caption.
        auto colors = *painter.pal;
        if (mismatch) {
            colors.cardBg = Rgb(colors.dark ? 0x411F24 : 0xFFF0EF);
            colors.cardStroke = Rgb(colors.dark ? 0xE68489 : 0xCC5252);
            colors.textPrimary = Rgb(colors.dark ? 0xFFB4B5 : 0xAD1820);
            colors.textSecondary = Rgb(colors.dark ? 0xFFD6D5 : 0x84262A);
        } else {
            colors.cardBg = Rgb(colors.dark ? 0x392B12 : 0xFFF5DA);
            colors.cardStroke = Rgb(colors.dark ? 0xD39C39 : 0xC18416);
            colors.textPrimary = Rgb(colors.dark ? 0xFFCE69 : 0x895000);
            colors.textSecondary = Rgb(colors.dark ? 0xFFE5AB : 0x714501);
        }
        auto local = painter;
        local.pal = &colors;
        Card::Paint(local);
    }
};

struct ApprovalWindow final : Window {
    explicit ApprovalWindow(bool demo) : preview(demo) {}
    bool preview;
    bool decided = false;
    bool failed = false;
    AuthUIResult answer = AuthUIResult::Deny;
    Button* deny = nullptr;
    Countdown* countdown = nullptr;
    static constexpr UINT_PTR timerId = 0x4153;
    ULONGLONG deadline = 0;

    bool updateCountdown() {
        const auto seconds = (authui::remainingMs(deadline, GetTickCount64()) + 999) / 1000;
        if (!seconds) return false;
        countdown->SetText(std::to_wstring(seconds) + L" 秒后自动拒绝");
        return true;
    }
    bool OnAppMessage(UINT msg, WPARAM wp, LPARAM) override {
        if (msg != WM_TIMER || wp != timerId) return false;
        if (!updateCountdown()) finish(AuthUIResult::Deny);
        return true;
    }

    const wchar_t* ClassName() const override { return L"AutoSudo.Approval"; }
    const wchar_t* Title() const override {
        return preview ? L"AutoSudo · 授权预览（不会执行）" : L"AutoSudo · 执行授权";
    }
    void MinSize(int* w, int* h) const override { *w = 410; *h = 330; }
    void finish(AuthUIResult result) {
        if (decided) return;
        decided = true;
        answer = authui::remainingMs(deadline, GetTickCount64()) ? result : AuthUIResult::Deny;
        Close();
    }
    void OnCancel() override { finish(AuthUIResult::Deny); }
    void OnRenderFailure(const char*, HRESULT) override {
        failed = true;
        finish(AuthUIResult::Deny);
    }

    void build(const ApprovalPrompt& p) {
        auto root = EnsureContent();
        auto layout = new StackLayout();
        layout->padX = 0;
        root->SetLayout(layout);
        auto page = root->Add(new ScrollView());
        auto stack = static_cast<StackLayout*>(page->content->layout.get());
        stack->padY = 12;
        const bool system = p.level == L"SYSTEM";
        const bool mismatch = p.reason == HashMismatch;
        auto heading = page->Add(new Label(std::wstring(system ? L"是否允许此程序以 " : L"是否允许此程序以") +
            permissionLabel(p.level) + L"运行？", TextRole::Subtitle));
        heading->wrap = true;
        auto reason = page->Add(new Label(mismatch ? L"目标程序或关联文件的 SHA-256 与批准规则不一致。文件可能已更新或被篡改。"
            : p.reason == InsufficientLevel ? L"请求的权限超出匹配规则的批准上限。"
            : L"当前规则要求手动确认本次请求。"));
        reason->wrap = true;
        reason->secondary = !mismatch;

        if (mismatch || system) page->Add(new WarningCard(system, mismatch));
        auto fields = [](Card* card) {
            auto body = card->Set(new View());
            auto column = new StackLayout();
            column->padX = 0;
            body->SetLayout(column);
            return body;
        };
        auto field = [](View* body, std::wstring label, const std::wstring& value) {
            body->Add(new Label(std::move(label), TextRole::Caption))->secondary = true;
            body->Add(new Label(display(value)))->wrap = true;
        };
        auto identity = fields(page->Add(new Card()));
        field(identity, L"目标程序", p.target);
        field(identity, L"发起进程", p.caller);
        auto details = page->Add(new CardExpander(L"启动详情",
            L"工作目录及 " + std::to_wstring(p.arguments.size()) + L" 个参数"));
        details->header->icon = glyph::kInfo;
        auto body = fields(details->Add(new Card()));
        field(body, L"工作目录", p.directory.empty() ? L"未指定" : p.directory);
        for (size_t i = 0; i < p.arguments.size(); ++i)
            field(body, L"参数 " + std::to_wstring(i+1), p.arguments[i].empty() ? L"（空字符串）" : p.arguments[i]);

        auto actions = root->Add(new View());
        auto row = new RowLayout();
        row->pad = 20;
        actions->SetLayout(row);
        deadline = p.deadline;
        countdown = actions->Add(new Countdown());
        actions->Add(new ActionButton(L"允许本次运行", ButtonStyle::Standard,
            [this] { finish(AuthUIResult::Allow); }));
        deny = actions->Add(new ActionButton(L"拒绝", ButtonStyle::Accent,
            [this] { finish(AuthUIResult::Deny); }));
    }
};
}

AuthUIResult showApproval(const ApprovalPrompt& prompt, bool preview) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return AuthUIResult::Deny;
    struct ComScope { ~ComScope() { CoUninitialize(); } } scope;
    ApprovalWindow window(preview);
    window.SetCaptionButtons({{CaptionButtonRole::Close, true, {}, {}}});
    window.build(prompt);
    if (!window.updateCountdown()) return AuthUIResult::Deny;
    const int height = prompt.reason == HashMismatch || prompt.level == L"SYSTEM" ? 428 : 360;
    if (!window.Create(580, height, true, nullptr) || window.failed) return AuthUIResult::Deny;
    const auto style = GetWindowLongPtrW(window.hwnd, GWL_STYLE);
    SetWindowLongPtrW(window.hwnd, GWL_STYLE, style & ~(WS_MINIMIZEBOX | WS_MAXIMIZEBOX));
    if (!window.updateCountdown() || !SetTimer(window.hwnd, ApprovalWindow::timerId, 100, nullptr)) {
        window.Close();
        return AuthUIResult::Deny;
    }
    SetWindowPos(window.hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED);
    window.SetFocusTo(window.deny);
    const int status = window.Run();
    if (preview || status != 0 || window.failed || !window.decided) return AuthUIResult::Deny;
    return window.answer;
}
