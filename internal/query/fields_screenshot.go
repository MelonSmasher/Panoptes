package query

// screenshotFields describe a picture of the service.
var screenshotFields = []*Field{
	{Name: "has_screenshot", Group: Service, Type: Bool, Phase: 7, Single: true, Example: "true",
		Doc: "Whether there's a screenshot of the service"},
	digest("screenshot.hash", NoKey, 7, "The hash of the screenshot, for finding identical ones"),
	{Name: "screenshot.label", Group: Service, Type: Keyword, Phase: 7, Example: "login",
		Doc: "What the screenshot shows"},
	{Name: "screenshot.ocr_text", Group: Service, Type: Text, Phase: 7, FreeText: true, Example: "password",
		Doc: "Words read from the screenshot. Bare words search it too."},
}
