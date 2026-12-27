package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

// level is who may make a call. Each one may do what those before it may.
type level int

const (
	// nobody is what a call has that isn't in the table.
	nobody level = iota
	// anybody needs no session. What they send can still be wrong, such as a password.
	anybody
	// programs have a key. The call checks it itself, because it says what the call may see.
	programs
	// viewers are everyone who's signed in.
	viewers
	// editors also change what's said about devices. In the database, they're members.
	editors
	// admins also change the settings, and who may do what.
	admins
)

// levels are what the roles of users come to.
var levels = map[string]level{roleViewer: viewers, roleMember: editors, roleAdmin: admins}

// tooLow says what somebody would have to be.
var tooLow = map[level]error{
	viewers: errSignedOut,
	editors: refuse(connect.CodePermissionDenied, "this takes an editor or an administrator"),
	admins:  refuse(connect.CodePermissionDenied, "this takes an administrator"),
}

// rule is what the table says about a call.
type rule struct {
	least level
	// changes means that something is different after it, or that something happens because of it.
	changes bool
	// asks is set if it takes somebody who has just confirmed who they are. A session alone isn't enough for
	// what would let credentials out, or outlast it: it can be stolen, or left open. The text is what somebody
	// is doing, for the question. What only takes something away never asks: somebody who's shutting out a
	// thief mustn't be held up.
	asks string
	// mayAsk is for calls that decide it by what's asked for. They have to call Server.asksIf.
	mayAsk bool
	// wayOut is for calls that throw out whoever else has a session of this user. Whatever they're doing with it,
	// however much and however many things at once, mustn't keep its owner from that. So these don't wait for the
	// user's other calls, and their rows in the log count on their own.
	wayOut bool
}

// calls says who may make every call that there is: those of the web UI by their procedure, and the
// others by the pattern that they're served under. One that isn't in it is refused, and keeps the
// server from starting.
var calls = map[string]rule{
	apiv1connect.SessionServiceGetSessionProcedure:        {least: anybody},
	apiv1connect.SessionServiceSignInProcedure:            {least: anybody},
	apiv1connect.SessionServiceSignOutProcedure:           {least: anybody},
	apiv1connect.SessionServiceSignOutEverywhereProcedure: {least: viewers, changes: true, wayOut: true},
	apiv1connect.SessionServiceSetUpProcedure:             {least: anybody},
	apiv1connect.SessionServiceChangePasswordProcedure:    {least: viewers, changes: true, wayOut: true},
	apiv1connect.SessionServiceConfirmProcedure:           {least: viewers},
	apiv1connect.SessionServiceStartConfirmProcedure:      {least: viewers},
	apiv1connect.SessionServiceStartSignInProcedure:       {least: anybody},
	signOnPattern: {least: anybody}, signOnToPattern: {least: anybody},
	apiv1connect.SessionServiceSignInWithDirectoryProcedure: {least: anybody},
	apiv1connect.SessionServiceStartDirectoryLinkProcedure:  {least: viewers},
	apiv1connect.SessionServiceStartLinkProcedure:           {least: viewers},
	apiv1connect.SessionServiceGetPendingLinkProcedure:      {least: viewers},
	apiv1connect.SessionServiceConfirmLinkProcedure:         {least: viewers, changes: true, asks: "linking your account"},
	apiv1connect.SessionServiceCancelLinkProcedure:          {least: viewers},

	apiv1connect.SearchServiceListFiltersProcedure: {least: viewers},
	apiv1connect.SearchServiceParseProcedure:       {least: viewers},
	apiv1connect.SearchServiceCountProcedure:       {least: viewers},
	apiv1connect.SearchServiceSearchProcedure:      {least: viewers},
	apiv1connect.SearchServiceReportProcedure:      {least: viewers},
	apiv1connect.SearchServiceListFoundProcedure:   {least: viewers},

	apiv1connect.DeviceServiceGetDeviceProcedure:            {least: viewers},
	apiv1connect.DeviceServiceGetDocumentProcedure:          {least: viewers},
	apiv1connect.DeviceServiceGetSwitchProcedure:            {least: viewers},
	apiv1connect.DeviceServiceListConnectedProcedure:        {least: viewers},
	apiv1connect.DeviceServiceListWaitingAddressesProcedure: {least: viewers},
	apiv1connect.DeviceServiceGetDeviceDaysProcedure:        {least: viewers},
	apiv1connect.DeviceServiceListSystemsProcedure:          {least: viewers},
	apiv1connect.DeviceServiceListHiddenDevicesProcedure:    {least: viewers},
	apiv1connect.OccupancyServiceListOccupancyProcedure:     {least: viewers},
	apiv1connect.AddressServiceListAddressHoldersProcedure:  {least: viewers},
	apiv1connect.AddressServiceListRangeAddressesProcedure:  {least: viewers},
	// It has the server ask DNS, so it's for those who are about to use an address.
	apiv1connect.AddressServiceLookUpNamesProcedure: {least: editors},

	apiv1connect.AddressServiceReserveAddressesProcedure:  {least: editors, changes: true},
	apiv1connect.AddressServiceCancelReservationProcedure: {least: editors, changes: true},
	apiv1connect.AddressServiceSetDhcpPartProcedure:       {least: editors, changes: true},
	apiv1connect.AddressServiceLetGoOfAddressProcedure:    {least: editors, changes: true},
	apiv1connect.AddressServiceSetAllReachableProcedure:   {least: editors, changes: true},

	apiv1connect.PortServiceListPortsProcedure:           {least: viewers},
	apiv1connect.PortServiceListPortHostsProcedure:       {least: viewers},
	apiv1connect.PortServiceListPortChangesProcedure:     {least: viewers},
	apiv1connect.PortServiceListVlansProcedure:           {least: viewers},
	apiv1connect.DeviceServiceListTimelineProcedure:      {least: viewers},
	apiv1connect.DeviceServiceUpdateDeviceProcedure:      {least: editors, changes: true},
	apiv1connect.DeviceServiceUpdateDevicesProcedure:     {least: editors, changes: true},
	apiv1connect.DeviceServiceUndoUpdateDevicesProcedure: {least: editors, changes: true},
	apiv1connect.DeviceServicePreviewDeletionProcedure:   {least: admins},
	// It's the only call that destroys what nobody can put back, so a session that was left open isn't enough.
	apiv1connect.DeviceServiceDeleteDeviceProcedure: {least: admins, changes: true, asks: "deleting a device"},

	apiv1connect.TagRuleServiceListTagRulesProcedure:        {least: viewers},
	apiv1connect.TagRuleServiceListTagRuleDevicesProcedure:  {least: viewers},
	apiv1connect.TagRuleServicePreviewTagRuleProcedure:      {least: admins},
	apiv1connect.TagRuleServiceCreateTagRuleProcedure:       {least: admins, changes: true},
	apiv1connect.TagRuleServiceUpdateTagRuleProcedure:       {least: admins, changes: true},
	apiv1connect.TagRuleServiceDeleteTagRuleProcedure:       {least: admins, changes: true},
	apiv1connect.TagRuleServiceSetTagRuleExceptionProcedure: {least: editors, changes: true},

	apiv1connect.SameDeviceServiceListLikelySameProcedure: {least: viewers},
	apiv1connect.SameDeviceServiceListDecisionsProcedure:  {least: viewers},
	// A preview tries it, and takes it back. Meanwhile, nobody else can change the two devices.
	apiv1connect.SameDeviceServicePreviewMergeProcedure: {least: editors},
	apiv1connect.SameDeviceServicePreviewSplitProcedure: {least: editors},
	apiv1connect.SameDeviceServiceMergeDevicesProcedure: {least: editors, changes: true, mayAsk: true},
	apiv1connect.SameDeviceServiceSplitDeviceProcedure:  {least: editors, changes: true},
	apiv1connect.SameDeviceServiceKeepApartProcedure:    {least: editors, changes: true},
	apiv1connect.SameDeviceServiceUndoDecisionProcedure: {least: editors, changes: true, mayAsk: true},

	apiv1connect.ScanServiceGetDeviceScansProcedure:        {least: viewers},
	apiv1connect.ScanServiceScanNowProcedure:               {least: admins, changes: true},
	apiv1connect.ScanServiceScanAllPortsProcedure:          {least: admins, changes: true},
	apiv1connect.ScanServiceAllowAllPortsProcedure:         {least: admins, changes: true},
	apiv1connect.ScanServiceUpdateScanSettingsProcedure:    {least: admins, changes: true},
	apiv1connect.ScanServiceSetOwnPortProcedure:            {least: editors, changes: true},
	apiv1connect.ScanServiceAllowVncPicturesProcedure:      {least: admins, changes: true, mayAsk: true},
	apiv1connect.ScanServiceAllowCameraPicturesProcedure:   {least: admins, changes: true, mayAsk: true},
	apiv1connect.ScanServiceGetPictureSettingsProcedure:    {least: admins},
	apiv1connect.ScanServiceUpdatePictureSettingsProcedure: {least: admins, changes: true, mayAsk: true},
	apiv1connect.ScanServiceCancelScanProcedure:            {least: admins, changes: true},

	apiv1connect.EventServiceListEventsProcedure:  {least: viewers},
	apiv1connect.EventServiceCountEventsProcedure: {least: viewers},

	apiv1connect.AuditServiceListAuditEntriesProcedure: {least: admins},

	apiv1connect.VulnerabilityServiceGetVulnerabilityOverviewProcedure:  {least: viewers},
	apiv1connect.VulnerabilityServiceListDeviceVulnerabilitiesProcedure: {least: viewers},
	apiv1connect.VulnerabilityServiceListVulnerabilitiesByNameProcedure: {least: viewers},
	apiv1connect.VulnerabilityServiceListUpdatesProcedure:               {least: viewers},
	apiv1connect.VulnerabilityServiceListUpdateDevicesProcedure:         {least: viewers},
	apiv1connect.VulnerabilityServiceSuppressVulnerabilityProcedure:     {least: editors, changes: true},
	apiv1connect.VulnerabilityServiceUnsuppressVulnerabilityProcedure:   {least: editors, changes: true},

	apiv1connect.TopologyServiceListTopologySitesProcedure: {least: viewers},
	apiv1connect.TopologyServiceGetTopologyProcedure:       {least: viewers},
	apiv1connect.TopologyServiceWhatIfPulledProcedure:      {least: viewers},

	apiv1connect.TrendServiceListTrendsProcedure:    {least: viewers},
	apiv1connect.TrendServiceGetTrendProcedure:      {least: viewers},
	apiv1connect.TrendServiceCompareDaysProcedure:   {least: viewers},
	apiv1connect.TrendServiceTrackSearchProcedure:   {least: editors, changes: true},
	apiv1connect.TrendServiceUntrackSearchProcedure: {least: editors, changes: true},

	apiv1connect.SavedSearchServiceListSavedSearchesProcedure: {least: viewers},
	// Viewers only have searches of their own. The calls look at whose it is: see user.edits.
	apiv1connect.SavedSearchServiceCreateSavedSearchProcedure: {least: viewers, changes: true},
	apiv1connect.SavedSearchServiceUpdateSavedSearchProcedure: {least: viewers, changes: true},
	apiv1connect.SavedSearchServiceDeleteSavedSearchProcedure: {least: viewers, changes: true},

	apiv1connect.AlertRuleServiceListAlertRulesProcedure:   {least: admins},
	apiv1connect.AlertRuleServiceCreateAlertRuleProcedure:  {least: admins, changes: true},
	apiv1connect.AlertRuleServiceUpdateAlertRuleProcedure:  {least: admins, changes: true},
	apiv1connect.AlertRuleServiceDeleteAlertRuleProcedure:  {least: admins, changes: true},
	apiv1connect.AlertRuleServicePreviewAlertRuleProcedure: {least: admins},

	apiv1connect.SignInSettingsServiceGetSignInSettingsProcedure: {least: admins},
	apiv1connect.SignInSettingsServiceCreateSignInDraftProcedure: {least: admins, changes: true, asks: "changing how people sign in"},
	apiv1connect.SignInSettingsServiceUpdateSignInDraftProcedure: {least: admins, changes: true, asks: "changing how people sign in"},
	apiv1connect.SignInSettingsServiceDeleteSignInDraftProcedure: {least: admins, changes: true, asks: "changing how people sign in"},
	apiv1connect.SignInSettingsServiceTestSignInDraftProcedure:   {least: admins, changes: true, asks: "sending the password of a service account"},
	apiv1connect.SignInSettingsServiceStartSignInTestProcedure:   {least: admins, changes: true, asks: "trying out how people sign in"},
	apiv1connect.SignInSettingsServiceTurnOnDirectoryProcedure:   {least: admins, changes: true, asks: "changing how people sign in"},
	apiv1connect.SignInSettingsServiceEditDirectoryProcedure:     {least: admins, changes: true, asks: "changing how people sign in"},
	apiv1connect.SignInSettingsServiceTurnOffDirectoryProcedure:  {least: admins, changes: true},
	apiv1connect.SignInSettingsServiceRemoveDirectoryProcedure:   {least: admins, changes: true},

	apiv1connect.DirectoryComputersServiceListDirectoryComputerSourcesProcedure:   {least: admins},
	apiv1connect.DirectoryComputersServiceCreateDirectoryComputerSourceProcedure:  {least: admins, changes: true, asks: "adding a directory to read computers from"},
	apiv1connect.DirectoryComputersServiceUpdateDirectoryComputerSourceProcedure:  {least: admins, changes: true, asks: "changing a directory that reads computers"},
	apiv1connect.DirectoryComputersServiceDeleteDirectoryComputerSourceProcedure:  {least: admins, changes: true, asks: "deleting a directory and its computer list"},
	apiv1connect.DirectoryComputersServiceTurnOnDirectoryComputerSourceProcedure:  {least: admins, changes: true, asks: "turning on reading computers from a directory"},
	apiv1connect.DirectoryComputersServiceTurnOffDirectoryComputerSourceProcedure: {least: admins, changes: true},
	apiv1connect.DirectoryComputersServiceReadDirectoryComputersNowProcedure:      {least: admins, changes: true},
	apiv1connect.DirectoryComputersServiceListDirectoryComputersProcedure:         {least: admins},
	apiv1connect.DirectoryComputersServiceGetComputerOfDeviceProcedure:            {least: admins},

	apiv1connect.NotificationServiceGetNotificationsProcedure: {least: admins},
	apiv1connect.NotificationServiceCreateChannelProcedure:    {least: admins, changes: true, asks: "adding a channel for alerts"},
	apiv1connect.NotificationServiceUpdateChannelProcedure:    {least: admins, changes: true, mayAsk: true},
	apiv1connect.NotificationServiceDeleteChannelProcedure:    {least: admins, changes: true},
	apiv1connect.NotificationServiceTestChannelProcedure:      {least: admins, changes: true},
	apiv1connect.NotificationServiceSetSubscriptionsProcedure: {least: admins, changes: true},
	apiv1connect.NotificationServiceListDeliveriesProcedure:   {least: admins},
	apiv1connect.NotificationServiceRetryDeliveriesProcedure:  {least: admins, changes: true},
	apiv1connect.NotificationServiceGetAlertsStateProcedure:   {least: viewers},

	apiv1connect.UserServiceListUserAccessProcedure: {least: admins},
	apiv1connect.UserServiceListUsersProcedure:      {least: admins},
	apiv1connect.UserServiceCreateUserProcedure:     {least: admins, changes: true, asks: "adding somebody"},
	apiv1connect.UserServiceSetUserRoleProcedure:    {least: admins, changes: true, mayAsk: true},
	apiv1connect.UserServiceGetRoleByGroupProcedure: {least: admins},
	apiv1connect.UserServiceLetInProcedure:          {least: admins, changes: true, asks: "letting somebody in"},
	apiv1connect.UserServiceTurnAwayProcedure:       {least: admins, changes: true},
	apiv1connect.UserServiceRemoveLinkProcedure:     {least: admins, changes: true, asks: "giving somebody a password"},
	apiv1connect.UserServiceResetPasswordProcedure:  {least: admins, changes: true, asks: "giving somebody a password"},
	apiv1connect.UserServiceDisableUserProcedure:    {least: admins, changes: true},
	apiv1connect.UserServiceEnableUserProcedure:     {least: admins, changes: true, asks: "letting somebody in again"},
	apiv1connect.UserServiceRemoveUserProcedure:     {least: admins, changes: true, asks: "removing a user for good"},
	apiv1connect.UserServiceBecomeOwnerProcedure:    {least: admins, changes: true, asks: "becoming the owner"},

	apiv1connect.LookupKeyServiceListLookupKeysProcedure:  {least: admins},
	apiv1connect.LookupKeyServiceCreateLookupKeyProcedure: {least: admins, changes: true, asks: "making a lookup key"},
	apiv1connect.LookupKeyServiceRevokeLookupKeyProcedure: {least: admins, changes: true},

	apiv1connect.NetworkSignInServiceCreateSignInServerProcedure: {least: admins, changes: true, asks: "adding a sign-in server"},
	apiv1connect.NetworkSignInServiceRevokeSignInServerProcedure: {least: admins, changes: true},
	apiv1connect.NetworkSignInServiceDeleteSignInServerProcedure: {least: admins, changes: true, asks: "removing a sign-in server and all its records"},
	apiv1connect.NetworkSignInServiceListSignInServersProcedure:  {least: admins},
	apiv1connect.NetworkSignInServiceListDeviceSignInsProcedure:  {least: admins},
	apiv1connect.NetworkSignInServiceListRefusalsProcedure:       {least: admins},

	apiv1connect.WhoseServiceGetDeviceWhoseProcedure:      {least: admins},
	apiv1connect.WhoseServiceListPeopleProcedure:          {least: admins},
	apiv1connect.WhoseServiceGetPersonProcedure:           {least: admins},
	apiv1connect.WhoseServiceGetWhoseSettingsProcedure:    {least: admins},
	apiv1connect.WhoseServiceSetWhoseProcedure:            {least: admins, changes: true},
	apiv1connect.WhoseServiceMarkPolicyProcedure:          {least: admins, changes: true},
	apiv1connect.WhoseServiceDismissNamesProcedure:        {least: admins, changes: true},
	apiv1connect.WhoseServicePreviewPolicyProcedure:       {least: admins},
	apiv1connect.WhoseServiceFindAccountsProcedure:        {least: admins},
	apiv1connect.WhoseServiceAnswerComputersProcedure:     {least: admins, changes: true},
	apiv1connect.WhoseServiceMarkAccountProcedure:         {least: admins, changes: true},
	apiv1connect.ScriptKeyServiceListScriptKeysProcedure:  {least: admins},
	apiv1connect.ScriptKeyServiceCreateScriptKeyProcedure: {least: admins, changes: true, asks: "making a key for scripts"},
	apiv1connect.ScriptKeyServiceRevokeScriptKeyProcedure: {least: admins, changes: true},
	apiv1connect.ScriptKeyServiceWakeScriptKeyProcedure:   {least: admins, changes: true, asks: "waking a key for scripts"},

	apiv1connect.SettingsServiceGetSettingsProcedure:         {least: admins},
	apiv1connect.SettingsServiceCreateSiteProcedure:          {least: admins, changes: true},
	apiv1connect.SettingsServiceUpdateSiteProcedure:          {least: admins, changes: true},
	apiv1connect.SettingsServiceDeleteSiteProcedure:          {least: admins, changes: true},
	apiv1connect.SettingsServiceCreateAddressSpaceProcedure:  {least: admins, changes: true},
	apiv1connect.SettingsServiceUpdateAddressSpaceProcedure:  {least: admins, changes: true},
	apiv1connect.SettingsServiceDeleteAddressSpaceProcedure:  {least: admins, changes: true},
	apiv1connect.SettingsServiceCreateRangeProcedure:         {least: admins, changes: true, mayAsk: true},
	apiv1connect.SettingsServiceUpdateRangeProcedure:         {least: admins, changes: true, mayAsk: true},
	apiv1connect.SettingsServiceDeleteRangeProcedure:         {least: admins, changes: true, mayAsk: true},
	apiv1connect.SettingsServiceCheckRangeProcedure:          {least: admins},
	apiv1connect.SettingsServiceListRangeOffersProcedure:     {least: admins},
	apiv1connect.SettingsServiceDismissRangeOfferProcedure:   {least: admins, changes: true},
	apiv1connect.SettingsServiceRestoreRangeOfferProcedure:   {least: admins, changes: true},
	apiv1connect.SettingsServiceCreateExclusionProcedure:     {least: admins, changes: true},
	apiv1connect.SettingsServicePreviewExclusionProcedure:    {least: admins},
	apiv1connect.SettingsServiceUpdateExclusionProcedure:     {least: admins, changes: true, mayAsk: true},
	apiv1connect.SettingsServiceDeleteExclusionProcedure:     {least: admins, changes: true, mayAsk: true},
	apiv1connect.SettingsServiceAddOwnedNetworkProcedure:     {least: admins, changes: true},
	apiv1connect.SettingsServiceRemoveOwnedNetworkProcedure:  {least: admins, changes: true},
	apiv1connect.SettingsServiceAddMacConventionProcedure:    {least: admins, changes: true},
	apiv1connect.SettingsServiceRemoveMacConventionProcedure: {least: admins, changes: true},
	apiv1connect.SettingsServiceAddWifiNameProcedure:         {least: admins, changes: true},
	apiv1connect.SettingsServiceRemoveWifiNameProcedure:      {least: admins, changes: true},
	apiv1connect.SettingsServiceListWifiNamesProcedure:       {least: admins},
	apiv1connect.SettingsServiceSetCommonPortsProcedure:      {least: admins, changes: true},
	apiv1connect.SettingsServiceSetWholeBlocksProcedure:      {least: admins, changes: true},
	apiv1connect.SettingsServiceGetEveryPortProcedure:        {least: admins},
	apiv1connect.SettingsServiceSetRangeEveryPortProcedure:   {least: admins, changes: true},

	apiv1connect.SettingsServiceForecastDeletionProcedure:     {least: admins},
	apiv1connect.SettingsServiceSetDeletionProcedure:          {least: admins, changes: true, mayAsk: true},
	apiv1connect.SettingsServiceConfirmClockProcedure:         {least: admins, changes: true, asks: "saying that the date is right"},
	apiv1connect.SettingsServiceListVisitorNetworksProcedure:  {least: admins},
	apiv1connect.SettingsServiceCheckVisitorNetworkProcedure:  {least: admins},
	apiv1connect.SettingsServiceMarkVisitorNetworkProcedure:   {least: admins, changes: true},
	apiv1connect.SettingsServiceUpdateVisitorNetworkProcedure: {least: admins, changes: true},
	apiv1connect.SettingsServiceUnmarkVisitorNetworkProcedure: {least: admins, changes: true},

	// Whoever looks after the devices sees the alert, and knows whether the server is theirs.
	apiv1connect.ConnectionServiceListDeviceConnectionsProcedure: {least: viewers},
	apiv1connect.ConnectionServiceListPersonConnectionsProcedure: {least: admins},
	apiv1connect.DhcpLeaseServiceListLeaseServersProcedure:       {least: editors},
	apiv1connect.DhcpLeaseServiceCreateLeaseServerProcedure:      {least: admins, changes: true, asks: "adding a DHCP server that sends its leases"},
	apiv1connect.DhcpLeaseServiceDeleteLeaseServerProcedure:      {least: admins, changes: true, asks: "removing a DHCP server"},
	apiv1connect.DhcpLeaseServiceListDeviceLeasesProcedure:       {least: viewers},
	apiv1connect.DhcpLeaseServiceListDhcpNetworksProcedure:       {least: viewers},

	apiv1connect.SettingsServiceListDhcpServersProcedure:  {least: editors},
	apiv1connect.SettingsServiceAllowDhcpServerProcedure:  {least: editors, changes: true},
	apiv1connect.SettingsServiceRemoveDhcpServerProcedure: {least: editors, changes: true},

	apiv1connect.EyeServiceListEyesProcedure:              {least: admins},
	apiv1connect.EyeServiceGetEyeProcedure:                {least: admins},
	apiv1connect.EyeServiceUpdateEyeProcedure:             {least: admins, changes: true},
	apiv1connect.EyeServiceRevokeEyeProcedure:             {least: admins, changes: true, mayAsk: true},
	apiv1connect.EyeServiceCollectNowProcedure:            {least: admins, changes: true},
	apiv1connect.EyeServiceListEnrollmentTokensProcedure:  {least: admins},
	apiv1connect.EyeServiceCreateEnrollmentTokenProcedure: {least: admins, changes: true, asks: "making an enrollment token"},
	apiv1connect.EyeServiceRevokeEnrollmentTokenProcedure: {least: admins, changes: true},

	apiv1connect.InfrastructureServiceListInfrastructureDevicesProcedure:       {least: admins},
	apiv1connect.InfrastructureServiceCreateInfrastructureDeviceProcedure:      {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceUpdateInfrastructureDeviceProcedure:      {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceDeleteInfrastructureDeviceProcedure:      {least: admins, changes: true},
	apiv1connect.InfrastructureServiceTestInfrastructureDeviceProcedure:        {least: admins, changes: true},
	apiv1connect.InfrastructureServicePollInfrastructureDeviceProcedure:        {least: admins, changes: true},
	apiv1connect.InfrastructureServiceListInfrastructureSuggestionsProcedure:   {least: admins},
	apiv1connect.InfrastructureServiceDismissInfrastructureSuggestionProcedure: {least: admins, changes: true},
	apiv1connect.InfrastructureServiceRestoreInfrastructureSuggestionProcedure: {least: admins, changes: true},
	apiv1connect.InfrastructureServiceListSnmpLoginsProcedure:                  {least: admins},
	apiv1connect.InfrastructureServiceCreateSnmpLoginProcedure:                 {least: admins, changes: true},
	apiv1connect.InfrastructureServiceUpdateSnmpLoginProcedure:                 {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceDeleteSnmpLoginProcedure:                 {least: admins, changes: true},
	apiv1connect.InfrastructureServicePutSnmpLoginsTogetherProcedure:           {least: admins, changes: true, asks: "having switches share a login"},

	apiv1connect.WorkerServiceListWorkersProcedure:       {least: admins},
	apiv1connect.WorkerServiceListScansBySiteProcedure:   {least: admins},
	apiv1connect.WorkerServiceCreateWorkerProcedure:      {least: admins, changes: true, asks: "making a token for a worker"},
	apiv1connect.WorkerServiceCreateWorkerTokenProcedure: {least: admins, changes: true, asks: "making a token for a worker"},
	apiv1connect.WorkerServiceUpdateWorkerProcedure:      {least: admins, changes: true},
	apiv1connect.WorkerServiceRevokeWorkerProcedure:      {least: admins, changes: true},

	lookupOnePattern:   {least: programs},
	lookupManyPattern:  {least: programs},
	networkPostPattern: {least: programs},
	leasesPattern:      {least: programs},

	scriptSearchPattern: {least: programs},
	scriptCountPattern:  {least: programs},
	scriptDevicePattern: {least: programs},
	scriptExportPattern: {least: programs},
	// It says what those take and answer, and nothing about this installation.
	openAPIPattern: {least: anybody},

	apiv1connect.ProgramServiceTryCallProcedure: {least: admins},

	exportAddressesPattern: {least: viewers},

	exportPattern:      {least: viewers},
	exportPortsPattern: {least: viewers},
	screenshotPattern:  {least: viewers},
	logoPattern:        {least: viewers},
	setupPattern:       {least: admins},
	// Whatever else is under /api isn't there.
	noCallPattern: {least: anybody},
	// The web UI has nothing in it that's a secret. It asks for everything.
	sitePattern: {least: anybody},

	apiv1connect.InfrastructureServiceTakeInfrastructureDeviceOutOfServiceProcedure: {least: admins, changes: true},
	apiv1connect.InfrastructureServiceBringInfrastructureDeviceBackProcedure:        {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceApproveInfrastructureMacProcedure:             {least: admins, changes: true, asks: sendingLogin},
	apiv1connect.InfrastructureServiceMarkInfrastructureDeviceReplacedProcedure:     {least: admins, changes: true, asks: sendingLogin},
	apiv1connect.InfrastructureServiceReadGearOverV2CProcedure:                      {least: admins, changes: true, asks: sendingLogin},
	apiv1connect.InfrastructureServiceRemoveInfrastructureMacProcedure:              {least: admins, changes: true},
	apiv1connect.InfrastructureServiceListGearProcedure:                             {least: admins},
	apiv1connect.InfrastructureServiceListAllGearProcedure:                          {least: admins},
	apiv1connect.InfrastructureServiceListManagementNetworksProcedure:               {least: admins},
	apiv1connect.InfrastructureServiceCreateManagementNetworkProcedure:              {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceUpdateManagementNetworkProcedure:              {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceStartAskingManagementNetworkProcedure:         {least: admins, changes: true, asks: startAsking},
	apiv1connect.InfrastructureServiceDeleteManagementNetworkProcedure:              {least: admins, changes: true},
	apiv1connect.InfrastructureServiceAddManagementNetworksProcedure:                {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceLeaveManagementNetworkAloneProcedure:          {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceReadGearProcedure:                             {least: admins, changes: true, asks: readingGear},
	apiv1connect.InfrastructureServiceListSingleSnmpLoginsProcedure:                 {least: admins},
	apiv1connect.InfrastructureServiceCreateSingleSnmpLoginProcedure:                {least: admins, changes: true},
	apiv1connect.InfrastructureServiceUpdateSingleSnmpLoginProcedure:                {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceDeleteSingleSnmpLoginProcedure:                {least: admins, changes: true},
	apiv1connect.InfrastructureServiceGetSingleSnmpProcedure:                        {least: admins},
	apiv1connect.InfrastructureServiceTestSingleSnmpProcedure:                       {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceSaveSingleSnmpProcedure:                       {least: admins, changes: true, mayAsk: true},
	apiv1connect.InfrastructureServiceStopSingleSnmpProcedure:                       {least: admins, changes: true},
}

const (
	lookupOnePattern   = "GET /api/v1/lookup/{ip}"
	lookupManyPattern  = "POST /api/v1/lookup"
	networkPostPattern = "POST /api/v1/network-signins"
	leasesPattern      = "POST /api/v1/dhcp-leases"

	scriptSearchPattern = "GET /api/v1/search"
	scriptCountPattern  = "GET /api/v1/count"
	scriptDevicePattern = "GET /api/v1/devices/{id}"
	scriptExportPattern = "GET /api/v1/search/export"
	openAPIPattern      = "GET /api/v1/openapi.json"

	exportPattern      = "GET /api/v1/export"
	exportPortsPattern = "GET /api/v1/export/ports"
	screenshotPattern  = "GET /api/v1/screenshots/{id}"
	logoPattern        = "GET /api/v1/logos/{name}"
	setupPattern       = "GET /api/v1/setup/{name}"
	signOnPattern      = "GET /api/v1/sign-on/return"
	signOnToPattern    = "GET /api/v1/sign-on/return/{provider}"
	noCallPattern      = "/api/"
	sitePattern        = "/"
)

// routes are the calls that aren't protobuf.
func (s *Server) routes() map[string]http.HandlerFunc {
	all := map[string]http.HandlerFunc{
		exportAddressesPattern: s.exportAddresses, openAPIPattern: s.serveOpenAPI,
		networkPostPattern: nps.Handler(nps.NewImporter(s.pool), s.networkSignInAttempt, s.log),
		leasesPattern:      leases.Handler(s.pool, s.networkSignInAttempt, s.log, s.now),
		exportPattern:      s.export, exportPortsPattern: s.exportPorts, screenshotPattern: s.screenshot, logoPattern: s.logo, setupPattern: s.setupZip, signOnPattern: s.cameBack, signOnToPattern: s.cameBack, noCallPattern: http.NotFound,
	}
	for _, c := range s.programs {
		all[c.pattern] = func(w http.ResponseWriter, r *http.Request) { c.answer(s, w, r) }
	}
	if s.site != nil {
		all[sitePattern] = s.site.ServeHTTP
	}
	return all
}

// procedures are all calls in the contract, whether anybody thought of them here or not.
func procedures() []string {
	var all []string
	protoregistry.GlobalFiles.RangeFilesByPackage(apiv1.File_panoptes_api_v1_session_proto.Package(), func(file protoreflect.FileDescriptor) bool {
		for i := range file.Services().Len() {
			service := file.Services().Get(i)
			for j := range service.Methods().Len() {
				all = append(all, fmt.Sprintf("/%s/%s", service.FullName(), service.Methods().Get(j).Name()))
			}
		}
		return true
	})
	return all
}

// checkCalls compares the table with what there is.
func checkCalls(table map[string]rule, procedures, routes []string) error {
	var problems []error
	known := map[string]bool{sitePattern: true} // there can be a server without the web UI
	for _, name := range slices.Concat(procedures, routes) {
		known[name] = true
		if table[name].least == nobody {
			problems = append(problems, fmt.Errorf("api: %s isn't in the table of calls, so nobody could say who may do that; see internal/api/calls.go", name))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(table)) {
		if !known[name] {
			problems = append(problems, fmt.Errorf("api: the table of calls has %s, which there isn't", name))
		}
	}
	return errors.Join(problems...)
}

// may reports whether a user may make a call.
func (u user) may(l level) bool {
	return l != nobody && levels[u.role] >= l && levels[u.role] >= viewers
}

// admit finds out who makes a call, and whether they may. The context that it returns has the caller, if
// it takes one.
func (s *Server) admit(ctx context.Context, name, from string, header http.Header) (context.Context, error) {
	c := s.calls[name]
	switch c.least {
	case nobody:
		return ctx, refuse(connect.CodeUnimplemented, "there's no such call")
	case anybody, programs:
		return ctx, nil
	}
	who, err := s.authenticate(ctx, header)
	if err != nil {
		return ctx, err
	}
	if !who.may(c.least) {
		return ctx, tooLow[c.least]
	}
	if c.asks != "" && !who.confirmed(s.now()) {
		return ctx, who.confirmationNeeded(c.asks)
	}
	return context.WithValue(ctx, progressKey{}, &inProgress{who: who, rule: c, client: clientKey(from), now: s.now}), nil
}

// inProgress is a call that somebody is making who's signed in.
type inProgress struct {
	who  user
	rule rule
	// client is the address that the call comes from.
	client string
	now    func() time.Time
	// confirmed means that a transaction has asked again whether they may, and recorded that there's a row
	// in the log of changes, or that there needn't be one.
	confirmed, recorded bool
	// decided means that a call whose rule says mayAsk has thought about it.
	decided bool
	// again means that this is another try, and counted that what it changes has counted towards what a user can do.
	again, counted bool
	// keepsAway means that it changes what keeps eyes and workers away from something.
	keepsAway bool
}

type progressKey struct{}

var errNotDecided = errors.New("a call wanted to change something without deciding whether it takes somebody who has just confirmed who they are; see Server.asksIf")

// asksIf is for calls whose rule says mayAsk. If so, it returns an error unless the caller has just confirmed
// who they are. why is what they're doing. Whoever calls it mustn't have done anything yet that isn't undone
// with the transaction, because the same call comes again.
func (s *Server) asksIf(ctx context.Context, so bool, why string) error {
	c := ctx.Value(progressKey{}).(*inProgress)
	c.decided = true
	if so && !c.who.confirmed(s.now()) {
		return c.who.confirmationNeeded(why)
	}
	return nil
}

// confirm asks again, in the transaction of a change, whether whoever makes the call may. Since the call
// began, they could have been disabled, lost their password or got another role. The caller has locked
// their row before, so that none of it can happen until the transaction ends. From then on, caller has the
// role that they have now.
func confirm(ctx context.Context, tx pgx.Tx) error {
	c := ctx.Value(progressKey{}).(*inProgress)
	now, err := asNow(ctx, tx, c.who, c.now())
	if err != nil {
		return err
	}
	if !now.may(c.rule.least) {
		return tooLow[c.rule.least]
	}
	c.who, c.confirmed = now, true
	return nil
}

// asNow returns a user with the role that they have by now, if they're still signed in.
func asNow(ctx context.Context, q db.Querier, who user, now time.Time) (user, error) {
	err := q.QueryRow(ctx, `
		SELECT u.role FROM users u JOIN sessions s USING (org_id, user_id)
		WHERE u.org_id = $1 AND u.user_id = $2 AND u.disabled_at IS NULL AND s.session_id = $3 AND s.expires_at > $4`, who.orgID, who.id, who.sessionID, now).Scan(&who.role)
	if errors.Is(err, pgx.ErrNoRows) {
		return who, errSignedOut
	}
	if err != nil {
		return who, fmt.Errorf("asking again who makes a call: %w", err)
	}
	return who, nil
}

// stillMay refuses to go on with an answer that takes long, if whoever gets it has been signed out since, or has lost the role that it began
// with. What's in the answer goes by that.
func (s *Server) stillMay(ctx context.Context, who user) error {
	now, err := asNow(ctx, s.pool, who, s.now())
	if err == nil && !now.may(levels[who.role]) {
		return refuse(connect.CodePermissionDenied, "you have another role by now; start again")
	}
	return err
}

// write runs what a call changes, in one transaction, as long as its caller still may, and only if there's
// a row about it in the log of changes. Every call that changes something has to do that this way. The guard
// makes sure.
func (s *Server) write(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return s.writeLocked(ctx, lockCaller(ctx), fn)
}

// lockCaller locks the row of whoever makes a call, for writeLocked.
func lockCaller(ctx context.Context) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		who := caller(ctx)
		if _, err := tx.Exec(ctx, `SELECT FROM users WHERE org_id = $1 AND user_id = $2 FOR SHARE`, who.orgID, who.id); err != nil {
			return fmt.Errorf("asking again who makes a call: %w", err)
		}
		return nil
	}
}

// writeLocked is write for a call that changes users itself. lock has to lock the caller's row among others,
// in a statement of its own, so that the next one sees what somebody did whom this waited for.
func (s *Server) writeLocked(ctx context.Context, lock, fn func(tx pgx.Tx) error) error {
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return writeIn(ctx, tx, lock, fn) }); err != nil {
		return err
	}
	if c := ctx.Value(progressKey{}).(*inProgress); c.keepsAway {
		c.keepsAway = false
		s.keepAway.note(ctx, c.who.orgID)
	}
	return nil
}

// writeIn is writeLocked in a transaction that somebody else has begun, and will commit.
func writeIn(ctx context.Context, tx pgx.Tx, lock, fn func(tx pgx.Tx) error) error {
	if err := lock(tx); err != nil {
		return err
	}
	if err := confirm(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	switch c := ctx.Value(progressKey{}).(*inProgress); {
	case c.rule.mayAsk && !c.decided:
		return errNotDecided
	case c.rule.changes && !c.recorded:
		return errNotLogged
	}
	return nil
}

// unconfirmed is a mistake in a call that changes something.
func (s *Server) unconfirmed(ctx context.Context, name string) error {
	if c, ok := ctx.Value(progressKey{}).(*inProgress); ok && c.rule.changes && !c.confirmed {
		return fmt.Errorf("%s has changed something without asking again whether it may; see Server.write", name)
	}
	return nil
}

// guarded lets requests through to a route that their caller may make.
func (s *Server) guarded(pattern string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Only this much is limited in time. Some routes take longer.
		ctx, cancel := context.WithTimeout(r.Context(), maxTime)
		defer cancel()
		admitted, err := s.admit(ctx, pattern, r.RemoteAddr, r.Header)
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			s.answerProblem(ctx, w, pattern, "this can't be read", err)
			return
		}
		if c := admitted.Value(progressKey{}); c != nil {
			r = r.WithContext(context.WithValue(r.Context(), progressKey{}, c))
		}
		next(w, r)
	}
}

// answerProblem says what went wrong, to a browser that asked for a file. unknown is for what nobody
// expected, which the log has.
func (s *Server) answerProblem(ctx context.Context, w http.ResponseWriter, doing, unknown string, err error) {
	err = s.problem(ctx, doing, err)
	message := unknown
	if known := (*connect.Error)(nil); errors.As(err, &known) {
		message = known.Message()
	}
	http.Error(w, message, cmp.Or(httpStatus[connect.CodeOf(err)], http.StatusInternalServerError))
}

var httpStatus = map[connect.Code]int{
	connect.CodeInvalidArgument: http.StatusBadRequest, connect.CodeUnauthenticated: http.StatusUnauthorized,
	connect.CodePermissionDenied: http.StatusForbidden, connect.CodeUnimplemented: http.StatusNotFound, connect.CodeNotFound: http.StatusNotFound,
	connect.CodeUnavailable: http.StatusServiceUnavailable, connect.CodeResourceExhausted: http.StatusTooManyRequests,
	// For a file, it's always something on the server: its disk is full, or the log of changes can't be written.
	connect.CodeFailedPrecondition: http.StatusServiceUnavailable,
	connect.CodeDeadlineExceeded:   http.StatusGatewayTimeout, connect.CodeCanceled: http.StatusServiceUnavailable,
}

// guard lets the calls of the web UI through that their caller may make, and gives them a time limit.
type guard struct{ *Server }

// WrapUnary is for calls with one answer.
func (g guard) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		ctx, cancel := context.WithTimeout(ctx, maxTime)
		defer cancel()
		procedure := req.Spec().Procedure
		ctx, err := g.admit(ctx, procedure, req.Peer().Addr, req.Header())
		if err != nil {
			return nil, g.problem(ctx, procedure, err)
		}
		if c, ok := ctx.Value(progressKey{}).(*inProgress); ok && !c.rule.wayOut {
			done, err := g.ownCalls.take(ctx, c.who)
			if err != nil {
				return nil, g.problem(ctx, procedure, err)
			}
			defer done()
		}
		resp, err := next(ctx, req)
		if err == nil {
			err = g.unconfirmed(ctx, procedure)
		}
		if err != nil {
			return nil, g.problem(ctx, procedure, err)
		}
		// What one user sees isn't for a shared cache.
		resp.Header().Set("Cache-Control", "no-store")
		return resp, nil
	}
}

// WrapStreamingHandler is for calls with several answers or requests. There are none yet, and they
// mustn't be a way around the table once there are.
func (g guard) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		ctx, cancel := context.WithTimeout(ctx, maxTime)
		defer cancel()
		procedure := conn.Spec().Procedure
		ctx, err := g.admit(ctx, procedure, conn.Peer().Addr, conn.RequestHeader())
		if err != nil {
			return g.problem(ctx, procedure, err)
		}
		conn.ResponseHeader().Set("Cache-Control", "no-store")
		if err = next(ctx, conn); err == nil {
			err = g.unconfirmed(ctx, procedure)
		}
		if err != nil {
			return g.problem(ctx, procedure, err)
		}
		return nil
	}
}

// WrapStreamingClient is for clients, which this isn't.
func (guard) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}
