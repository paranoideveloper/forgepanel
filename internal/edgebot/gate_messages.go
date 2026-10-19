package edgebot

import "strings"

// gate_messages.go holds the Persian user-facing text for the channel gate. The
// audience is Persian-speaking, so these are in Persian by design; everything
// else in the bot stays English.

// channelLink turns "@name" into a t.me join link, or returns the value as-is
// when it is not a plain @username (e.g. a numeric id).
func channelLink(channel string) string {
	if strings.HasPrefix(channel, "@") {
		return "https://t.me/" + strings.TrimPrefix(channel, "@")
	}
	return channel
}

// joinPrompt is shown to a non-member who tries to use the bot.
func joinPrompt(channel string) string {
	return "برای استفاده از این ربات باید عضو کانال باشید:\n" +
		channel + "\n" + channelLink(channel) + "\n\n" +
		"بعد از عضو شدن، دوباره /start را بزنید."
}

// leftMessage is sent when a user is detected to have left the channel and their
// configs have been taken down.
func leftMessage(channel string) string {
	return "شما از کانال " + channel + " خارج شدید ❌\n" +
		"دسترسی شما قطع شد و کانفیگ‌هایتان غیرفعال شدند.\n" +
		"اگر دوباره عضو کانال شوید، دسترسی و کانفیگ‌ها با همان لینک قبلی برمی‌گردند."
}

// welcomeBack is sent when a rejoined user's Workers have been restored.
func welcomeBack() string {
	return "خوش برگشتید ✅\n" +
		"دسترسی شما دوباره فعال شد و کانفیگ‌هایتان با همان لینک قبلی بازیابی شدند."
}

// revokedByOwner is shown to a user the owner revoked or denied: channel
// membership alone does not let them back in.
func revokedByOwner() string {
	return "⛔ دسترسی شما به این ربات توسط مدیر لغو شده است."
}

// membershipRetry is shown when membership could not be checked right now (a
// Telegram hiccup) for someone not yet approved.
func membershipRetry() string {
	return "⏳ الان نتوانستم عضویت شما در کانال را بررسی کنم — یک دقیقه دیگر دوباره امتحان کنید."
}
