-- Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

-- Development databases only, because the customization package's Table item adds these columns on publish.

IF COL_LENGTH('dbo.WebHook', 'UsrUseDefaultDedup') IS NULL
BEGIN
    ALTER TABLE [dbo].[WebHook] ADD [UsrUseDefaultDedup] BIT NULL;
END

IF COL_LENGTH('dbo.WebHook', 'UsrDeduplicationHeader') IS NULL
BEGIN
    ALTER TABLE [dbo].[WebHook] ADD [UsrDeduplicationHeader] VARCHAR(64) NULL;
END

IF COL_LENGTH('dbo.WebHook', 'UsrIdDedupWindowHours') IS NULL
BEGIN
    ALTER TABLE [dbo].[WebHook] ADD [UsrIdDedupWindowHours] INT NULL;
END

IF COL_LENGTH('dbo.WebHook', 'UsrBodyHashDedupWindowMinutes') IS NULL
BEGIN
    ALTER TABLE [dbo].[WebHook] ADD [UsrBodyHashDedupWindowMinutes] INT NULL;
END

IF COL_LENGTH('dbo.WebHook', 'UsrFailureResponse') IS NULL
BEGIN
    ALTER TABLE [dbo].[WebHook] ADD [UsrFailureResponse] CHAR(1) NULL;
END
