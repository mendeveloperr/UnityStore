# UnityStore

Магазин UnityTok для iPhone с iOS 16 и новее. Автор — mentaldev.

Клиент на SwiftUI загружает стабильные версии UnityTok. IPA можно экспортировать, передать в AltStore Classic или подписать на устройстве с помощью своего сертификата и профиля.

## Сборка

В macOS с Xcode запусти команды из [.github/workflows/store.yml](.github/workflows/store.yml) или используй GitHub Actions при отправке изменений клиента. Сборка использует XcodeGen, ZIPFoundation и Zsign-Package. Полученный IPA требует подходящей подписи для установки.

## Сервер

В UnityStore/worker.mjs находится Cloudflare Worker с Durable Object. Для своего экземпляра замени адрес сервера в Store.swift, идентификатор администратора и ссылки в worker.mjs. Настрой собственные секреты TOKEN и HOOK через Wrangler и подключи webhook своего бота. Не публикуй токены и ключи.
