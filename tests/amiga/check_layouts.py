#!/usr/bin/env python3
# Riptide - verify the hand-written AmigaOS/AmiTCP definitions in src/amiga
# against the official NDK 3.2, the AmiTCP SDK and the SDK of the historical
# API that riptide.library and its compat alias provide (COMPAT_SDK).
# SPDX-License-Identifier: GPL-2.0-only
#
# 1. Structure offsets/sizes and constants: our headers are compiled for
#    m68k and the values extracted; then a test file is compiled against
#    the reference headers with _Static_assert()s that they are equal.
# 2. Library vector tables (bias + argument registers) are compared with
#    the reference FD files. riptide.library's names are mapped to the
#    reference names (COMPAT_FN_PREFIX), since its jump table is also
#    published as the compat alias and must stay binary compatible.
# 3. The Roadshow extensions of bsdsocket.library (version 4): the whole
#    vector table against the Roadshow SDK's SFD file, and src/amiga/
#    roadshow.h, rt_bpf.h and rt_bsdinfo.h against its netinclude headers
#    (ROADSHOW_SDK, default NDK/SANA+RoadshowTCP-IP: sfd/ and netinclude/).
# Nothing from the reference headers is copied into the repository.
import os
import re
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import gen_lvos  # noqa: E402

CC = os.environ.get('CC_M68K', 'm68k-linux-gnu-gcc')

# The reference SDK of the compat alias: its function prefix, FD file and
# library header, and our constants that carry a different name there.
COMPAT_FN_PREFIX = 'Miami'
COMPAT_FD = 'miami_lib.fd'
COMPAT_HDR = 'libraries/miami.h'
COMPAT_CONSTS = {'RIPTIDECPU_M68KREG': 'MIAMICPU_M68KREG', 'RIPTIDECPU_PPCV4': 'MIAMICPU_PPCV4'}


def compat_name(name):
    return COMPAT_FN_PREFIX + name[len('Riptide'):] if name.startswith('Riptide') else name
OBJCOPY = os.environ.get('OBJCOPY_M68K', 'm68k-linux-gnu-objcopy')

# (our struct, field or None for sizeof, reference struct, reference field)
def S(name, *fields, ref=None):
    ref = ref or name
    out = [('struct ' + name, None, 'struct ' + ref, None)]
    out += [('struct ' + name, f, 'struct ' + ref, f) for f in fields]
    return out

NDK_STRUCTS = (
    S('Node', 'ln_Succ', 'ln_Pred', 'ln_Type', 'ln_Pri', 'ln_Name') +
    S('MinNode', 'mln_Succ', 'mln_Pred') +
    S('List', 'lh_Head', 'lh_Tail', 'lh_TailPred', 'lh_Type', 'l_pad') +
    S('MinList', 'mlh_Head', 'mlh_Tail', 'mlh_TailPred') +
    S('Library', 'lib_Flags', 'lib_NegSize', 'lib_PosSize', 'lib_Version', 'lib_Revision',
      'lib_IdString', 'lib_Sum', 'lib_OpenCnt') +
    S('Task', 'tc_Flags', 'tc_State', 'tc_SigAlloc', 'tc_SigWait', 'tc_SigRecvd', 'tc_SigExcept',
      'tc_SPReg', 'tc_SPLower', 'tc_SPUpper', 'tc_MemEntry', 'tc_UserData') +
    S('MsgPort', 'mp_Flags', 'mp_SigBit', 'mp_SigTask', 'mp_MsgList') +
    S('Message', 'mn_ReplyPort', 'mn_Length') +
    S('SemaphoreRequest', 'sr_Link', 'sr_Waiter') +
    S('SignalSemaphore', 'ss_NestCount', 'ss_WaitQueue', 'ss_MultipleLink', 'ss_Owner',
      'ss_QueueCount') +
    S('Unit', 'unit_flags', 'unit_OpenCnt') +
    S('IORequest', 'io_Device', 'io_Unit', 'io_Command', 'io_Flags', 'io_Error') +
    S('IOStdReq', 'io_Command', 'io_Actual', 'io_Length', 'io_Data', 'io_Offset') +
    S('timeval', 'tv_secs', 'tv_micro', ref='timeval') +
    S('EClockVal', 'ev_hi', 'ev_lo') +
    S('timerequest', 'tr_node', 'tr_time') +
    S('Interrupt', 'is_Node', 'is_Data', 'is_Code') +
    S('Locale', 'loc_Flags', 'loc_CountryCode', 'loc_GMTOffset')[1:] +   # partial: no sizeof
    S('TagItem', 'ti_Tag', 'ti_Data') +
    S('Hook', 'h_Entry', 'h_SubEntry', 'h_Data') +
    S('DateStamp', 'ds_Days', 'ds_Minute', 'ds_Tick') +
    S('FileInfoBlock', 'fib_DirEntryType', 'fib_FileName', 'fib_Protection', 'fib_Size',
      'fib_Date', 'fib_Comment', 'fib_OwnerUID', 'fib_Reserved') +
    S('AnchorPath', 'ap_BreakBits', 'ap_FoundBreak', 'ap_Flags', 'ap_Strlen', 'ap_Info', 'ap_Buf') +
    [('struct Process', f, 'struct Process', f) for f in
     ('pr_MsgPort', 'pr_SegList', 'pr_StackSize', 'pr_Result2', 'pr_CurrentDir', 'pr_CIS',
      'pr_COS', 'pr_CLI', 'pr_WindowPtr')] +
    [('EXECBASE_LIBLIST_OFS', '=', 'struct ExecBase', 'LibList'),
     ('EXECBASE_PORTLIST_OFS', '=', 'struct ExecBase', 'PortList'),
     ('EXECBASE_ATTNFLAGS_OFS', '=', 'struct ExecBase', 'AttnFlags'),
     ('EXECBASE_ECLOCK_OFS', '=', 'struct ExecBase', 'ex_EClockFrequency'),
     ('EXECBASE_VBLANKFREQ_OFS', '=', 'struct ExecBase', 'VBlankFrequency')]
)
# intuition/gadtools/graphics/workbench (RiptidePrefs, src/amiga/os/intuition.h);
# Screen and Window are declared only up to the last field used
GUI_STRUCTS = (
    [('struct Screen', f, 'struct Screen', f) for f in
     ('Width', 'Height', 'BarHeight', 'WBorTop', 'WBorLeft', 'WBorRight', 'WBorBottom', 'Font', 'RastPort')] +
    [('struct Window', f, 'struct Window', f) for f in
     ('LeftEdge', 'Width', 'Height', 'WScreen', 'RPort', 'BorderLeft', 'BorderTop', 'BorderRight',
      'BorderBottom', 'FirstGadget', 'IDCMPFlags', 'UserPort')] +
    S('RastPort') +
    S('TextAttr', 'ta_Name', 'ta_YSize', 'ta_Style', 'ta_Flags') +
    S('IntuiMessage', 'Class', 'Code', 'Qualifier', 'IAddress', 'MouseX', 'MouseY', 'IDCMPWindow') +
    S('Gadget', 'LeftEdge', 'TopEdge', 'Width', 'Height', 'Flags', 'SpecialInfo', 'GadgetID', 'UserData') +
    S('NewGadget', 'ng_LeftEdge', 'ng_GadgetText', 'ng_TextAttr', 'ng_GadgetID', 'ng_Flags',
      'ng_VisualInfo', 'ng_UserData') +
    S('EasyStruct', 'es_Flags', 'es_Title', 'es_TextFormat', 'es_GadgetFormat') +
    S('WBArg', 'wa_Lock', 'wa_Name') +
    S('WBStartup', 'sm_Process', 'sm_NumArgs', 'sm_ArgList') +
    S('DiskObject', 'do_Gadget', 'do_Type', 'do_DefaultTool', 'do_ToolTypes') +
    # the MUI editor (src/amiga/prefs/mui.h)
    [('struct Screen', 'ViewPort', 'struct Screen', 'ViewPort')] +
    S('ViewPort', 'ColorMap') +
    # TextFont and FileRequester: up to the last field used
    [('struct TextFont', f, 'struct TextFont', f) for f in
     ('tf_YSize', 'tf_Style', 'tf_Flags', 'tf_XSize', 'tf_Baseline', 'tf_BoldSmear')] +
    S('IClass', 'cl_Dispatcher', 'cl_Super', 'cl_ID', 'cl_InstOffset', 'cl_InstSize', 'cl_Flags') +
    S('_Object', 'o_Node', 'o_Class') +
    S('opSet', 'ops_AttrList', 'ops_GInfo') +
    S('opGet', 'opg_AttrID', 'opg_Storage') +
    S('IBox', 'Left', 'Top', 'Width', 'Height') +
    S('NewMenu', 'nm_Type', 'nm_Label', 'nm_CommKey', 'nm_Flags', 'nm_MutualExclude', 'nm_UserData')
)
GUI_CONSTS = '''GFLG_SELECTED GFLG_DISABLED IDCMP_REFRESHWINDOW IDCMP_MOUSEBUTTONS IDCMP_MOUSEMOVE IDCMP_GADGETDOWN
IDCMP_GADGETUP IDCMP_CLOSEWINDOW IDCMP_RAWKEY IDCMP_VANILLAKEY IDCMP_INTUITICKS WA_Left WA_Top WA_Width WA_Height
WA_IDCMP WA_Gadgets WA_Title WA_InnerWidth WA_InnerHeight WA_PubScreen WA_DragBar WA_DepthGadget WA_CloseGadget
WA_Activate WA_SimpleRefresh WA_SmartRefresh WA_AutoAdjust WA_NewLookMenus GA_Disabled GT_TagBase GTCB_Checked
GTLV_Top GTLV_Labels GTLV_ReadOnly GTTX_Text GTCY_Labels GTCY_Active GTST_String GTST_MaxChars GTIN_Number GTIN_MaxChars
GTLV_ShowSelected GTLV_Selected GTTX_Border GT_Underscore GTCB_Scaled GTLV_MakeVisible BUTTON_KIND CHECKBOX_KIND
INTEGER_KIND LISTVIEW_KIND CYCLE_KIND STRING_KIND TEXT_KIND ARROWIDCMP BUTTONIDCMP CHECKBOXIDCMP INTEGERIDCMP
LISTVIEWIDCMP CYCLEIDCMP STRINGIDCMP TEXTIDCMP PLACETEXT_LEFT PLACETEXT_RIGHT PLACETEXT_ABOVE PLACETEXT_IN
NG_HIGHLABEL JAM1 FSF_BOLD OBP_Precision PRECISION_GUI OM_NEW OM_DISPOSE OM_SET OM_GET OM_ADDMEMBER OM_REMMEMBER
NM_END NM_TITLE NM_ITEM NM_BARLABEL CHECKIT MENUTOGGLE CHECKED IDCMP_MENUPICK IECODE_UP_PREFIX IEQUALIFIER_LSHIFT
IEQUALIFIER_RSHIFT'''.split()
# the MUI SDK (MUI_SDK= its Developer drawer): RiptidePrefs' own MUI header
MUI_STRUCTS = (
    S('MUI_GlobalInfo', 'mgi_ApplicationObject') +
    S('MUI_NotifyData', 'mnd_GlobalInfo', 'mnd_UserData', 'mnd_ObjectID') +
    S('MUI_MinMax', 'MinWidth', 'MinHeight', 'MaxWidth', 'MaxHeight', 'DefWidth', 'DefHeight') +
    S('MUI_RenderInfo', 'mri_WindowObject', 'mri_Screen', 'mri_DrawInfo', 'mri_Pens', 'mri_Window', 'mri_RastPort',
      'mri_Flags') +
    S('MUI_AreaData', 'mad_RenderInfo', 'mad_Font', 'mad_MinMax', 'mad_Box', 'mad_addleft', 'mad_addtop',
      'mad_subwidth', 'mad_subheight', 'mad_Flags') +
    [('struct rt_mui_objhead', 'mad', 'struct __dummyXFC2__', 'mad')] +
    S('MUI_CustomClass', 'mcc_UserData', 'mcc_UtilityBase', 'mcc_IntuitionBase', 'mcc_Super', 'mcc_Class') +
    S('MUI_EventHandlerNode', 'ehn_Node', 'ehn_Priority', 'ehn_Flags', 'ehn_Object', 'ehn_Class', 'ehn_Events') +
    S('MUIP_AskMinMax', 'MinMaxInfo') + S('MUIP_Draw', 'flags') + S('MUIP_HandleEvent', 'imsg', 'muikey') +
    S('MUIP_CreateShortHelp', 'mx', 'my') +
    S('MUI_InputHandlerNode', 'ihn_Node', 'ihn_Object', 'ihn_Flags', 'ihn_Method') +
    [('struct rt_filereq', f, 'struct FileRequester', f) for f in ('fr_File', 'fr_Drawer')]
)
MUI_CONSTS = '''MUIA_Application_Title MUIA_FixWidthTxt MUIA_Window_DefaultObject MUIA_Application_Version MUIA_Application_Copyright MUIA_Application_Author
MUIA_Application_Description MUIA_Application_Base MUIA_Application_Window MUIA_Application_Sleep
MUIA_Application_UseCommodities MUIA_Application_UseRexx MUIA_Window_Title MUIA_Window_ID MUIA_Window_RootObject
MUIA_Window_Open MUIA_Window_CloseRequest MUIA_Window_Menustrip MUIA_Window_PublicScreen MUIA_Window_ActiveObject
MUIA_Window_Window MUIA_Window_Screen MUIA_Window_ScreenTitle MUIA_Window_LeftEdge MUIA_Window_TopEdge MUIA_Window_Width MUIA_Window_Height
MUIA_Window_Sleep MUIA_Window_RefWindow MUIA_Window_Activate MUIA_Group_Child MUIA_Group_Horiz MUIA_Group_Columns MUIA_Group_PageMode MUIA_Group_ActivePage
MUIA_Group_Spacing MUIA_Group_HorizSpacing MUIA_Group_VertSpacing MUIA_Group_SameSize MUIA_InnerLeft
MUIA_InnerRight MUIA_InnerTop MUIA_InnerBottom MUIA_HorizWeight MUIA_VertWeight MUIA_Frame MUIA_Background
MUIA_ShortHelp MUIA_ControlChar MUIA_CycleChain MUIA_Disabled MUIA_FillArea MUIA_InputMode MUIA_Selected
MUIA_Pressed MUIA_FixHeight MUIA_UserData MUIA_NoNotify MUIA_String_Contents MUIA_String_MaxLen
MUIA_String_Acknowledge MUIA_Cycle_Entries MUIA_Cycle_Active MUIA_List_ConstructHook MUIA_List_DestructHook
MUIA_List_Active MUIA_List_Quiet MUIA_Listview_List MUIA_Menuitem_Checked MUIA_Menuitem_Enabled
MUIM_Application_NewInput MUIM_Application_ReturnID MUIM_Application_PushMethod MUIM_Notify MUIM_Set
MUIM_NoNotifySet MUIM_List_Clear MUIM_List_InsertSingle MUIM_List_Jump MUIM_FindUData MUIM_Window_AddEventHandler
MUIM_Window_RemEventHandler MUIM_Setup MUIM_Cleanup MUIM_AskMinMax MUIM_Draw MUIM_Show MUIM_Hide MUIM_HandleEvent
MUIM_CreateShortHelp MUIM_DeleteShortHelp MUIM_Group_InitChange MUIM_Group_ExitChange MUIV_EveryTime
MUIV_TriggerValue MUIV_NotTriggerValue MUIV_Application_ReturnID_Quit MUIV_Window_LeftEdge_Centered
MUIV_Window_TopEdge_Centered MUIV_Frame_None MUIV_Frame_String MUIV_Frame_InputList MUIV_InputMode_RelVerify
MUIV_InputMode_Toggle MUIV_Frame_ImageButton MUII_ButtonBack MUII_CheckMark MUIA_ShowSelState MUIA_Image_Spec
MUIA_Image_FreeVert
MUIV_List_Active_Off MUIV_List_Insert_Bottom MUIV_List_ConstructHook_String MUIV_List_DestructHook_String
MUIO_Checkmark MUIO_Cycle MUIO_String MUIO_MenustripNM MUI_EventHandlerRC_Eat MUI_MAXMAX MADF_DRAWOBJECT MUIE_SingleTask
MUIA_Application_SingleTask MUIA_Application_DoubleStart MUIA_Application_Iconified MUIM_Window_ToFront MUIM_Window_ScreenToFront
MADF_DRAWUPDATE MPEN_SHINE MPEN_HALFSHINE MPEN_BACKGROUND MPEN_HALFSHADOW MPEN_SHADOW MPEN_TEXT MPEN_FILL MPEN_MARK
MUIKEY_PRESS MUIKEY_UP MUIKEY_DOWN MUIIHNF_TIMER MUIM_Application_AddInputHandler
MUIM_Application_RemInputHandler'''.split()
MUI_RT_CONSTS = '''ASL_FileRequest ASLFR_TitleText ASLFR_InitialFile ASLFR_InitialDrawer ASLFR_DoSaveMode'''.split()
SANA_STRUCTS = (
    S('IOSana2Req', 'ios2_WireError', 'ios2_PacketType', 'ios2_SrcAddr', 'ios2_DstAddr',
      'ios2_DataLength', 'ios2_Data', 'ios2_StatData', 'ios2_BufferManagement') +
    S('Sana2DeviceQuery', 'SizeAvailable', 'SizeSupplied', 'DevQueryFormat', 'DeviceLevel',
      'AddrFieldSize', 'MTU', 'BPS', 'HardwareType', 'RawMTU') +
    S('Sana2DeviceStats', 'PacketsReceived', 'PacketsSent', 'BadData', 'Overruns',
      'UnknownTypesReceived', 'Reconfigurations', 'LastStart') +
    S('Sana2SpecialStatRecord', 'Type', 'Count', 'String') +
    S('Sana2SpecialStatHeader', 'RecordCountMax', 'RecordCountSupplied')
)
NDK_CONSTS = '''NT_INTERRUPT INTB_VERTB NT_LIBRARY NT_MSGPORT NT_MESSAGE NT_REPLYMSG NT_TASK NT_PROCESS LIBF_CHANGED
LIBF_SUMUSED LIBF_DELEXP PA_SIGNAL PA_IGNORE SIGBREAKF_CTRL_C SIGBREAKF_CTRL_D SIGBREAKF_CTRL_E
SIGBREAKF_CTRL_F SIGF_SINGLE IOF_QUICK CMD_READ CMD_WRITE CMD_NONSTD IOERR_ABORTED MEMF_PUBLIC MEMF_CLEAR
MEMF_ANY TAG_DONE TAG_IGNORE TAG_MORE TAG_SKIP TAG_USER UNIT_MICROHZ UNIT_VBLANK TR_ADDREQUEST
TR_GETSYSTIME MODE_OLDFILE MODE_NEWFILE MODE_READWRITE OFFSET_BEGINNING OFFSET_END SHARED_LOCK
ACCESS_READ ERROR_DISK_FULL ERROR_NO_MORE_ENTRIES ERROR_BREAK GVF_GLOBAL_ONLY TICKS_PER_SECOND SYS_Input SYS_Output
SYS_Asynch'''.split()
SANA_CONSTS = '''SANA2IOF_RAW SANA2IOF_BCAST SANA2IOF_MCAST S2_CopyToBuff S2_CopyFromBuff S2_PacketFilter
S2_DEVICEQUERY S2_GETSTATIONADDRESS S2_CONFIGINTERFACE S2_BROADCAST S2_ONEVENT S2_ONLINE S2_OFFLINE
S2_GETGLOBALSTATS S2_GETSPECIALSTATS S2SS_ETHERNET_BADMULTICAST S2SS_ETHERNET_RETRIES S2SS_ETHERNET_FIFO_UNDERRUNS S2WireType_Ethernet S2WireType_PPP S2WireType_SLIP S2ERR_OUTOFSERVICE S2ERR_BAD_STATE
S2WERR_IS_CONFIGURED S2EVENT_ONLINE S2EVENT_OFFLINE S2EVENT_ERROR SANA2_MAX_ADDR_BYTES'''.split()

NET_STRUCTS = (
    S('hostent', 'h_name', 'h_aliases', 'h_addrtype', 'h_length', 'h_addr_list') +
    S('netent', 'n_name', 'n_aliases', 'n_addrtype', 'n_net') +
    S('servent', 's_name', 's_aliases', 's_port', 's_proto') +
    S('protoent', 'p_name', 'p_aliases', 'p_proto') +
    S('addrinfo', 'ai_flags', 'ai_family', 'ai_socktype', 'ai_protocol', 'ai_addrlen',
      'ai_canonname', 'ai_addr', 'ai_next') +
    S('iovec', 'iov_base', 'iov_len') +
    S('msghdr', 'msg_name', 'msg_namelen', 'msg_iov', 'msg_iovlen', 'msg_control',
      'msg_controllen', 'msg_flags') +
    S('cmsghdr', 'cmsg_len', 'cmsg_level', 'cmsg_type') +
    S('if_nameindex', 'if_index', 'if_name') +
    S('UserGroupCredentials', 'cr_ruid', 'cr_rgid', 'cr_umask', 'cr_euid', 'cr_ngroups',
      'cr_groups', 'cr_session', 'cr_login') +
    # Riptide's core ABI structures handed to applications verbatim
    [('struct rt_sockaddr_in', None, 'struct sockaddr_in', None),
     ('struct rt_sockaddr_in', 'sin_len', 'struct sockaddr_in', 'sin_len'),
     ('struct rt_sockaddr_in', 'sin_family', 'struct sockaddr_in', 'sin_family'),
     ('struct rt_sockaddr_in', 'sin_port', 'struct sockaddr_in', 'sin_port'),
     ('struct rt_sockaddr_in', 'sin_addr', 'struct sockaddr_in', 'sin_addr'),
     ('struct rt_sockaddr', None, 'struct sockaddr', None),
     ('struct rt_linger', None, 'struct linger', None),
     ('struct rt_ifreq', None, 'struct ifreq', None),
     ('struct rt_ifconf', None, 'struct ifconf', None)] +
    S('rt_ortentry', 'rt_hash', 'rt_dst', 'rt_gateway', 'rt_flags', 'rt_refcnt', 'rt_use', 'rt_ifp',
      ref='ortentry') +
    S('rt_ifaliasreq', 'ifra_name', 'ifra_addr', 'ifra_broadaddr', 'ifra_mask', ref='ifaliasreq')
)
NET_CONSTS = '''SBTF_REF SBTF_SET SBTC_BREAKMASK SBTC_SIGIOMASK SBTC_SIGURGMASK SBTC_SIGEVENTMASK SBTC_ERRNO
SBTC_HERRNO SBTC_DTABLESIZE SBTC_FDCALLBACK SBTC_LOGSTAT SBTC_LOGTAGPTR SBTC_LOGFACILITY SBTC_LOGMASK
SBTC_ERRNOSTRPTR SBTC_HERRNOSTRPTR SBTC_IOERRNOSTRPTR SBTC_S2ERRNOSTRPTR SBTC_S2WERRNOSTRPTR
SBTC_ERRNOBYTEPTR SBTC_ERRNOWORDPTR SBTC_ERRNOLONGPTR SBTC_HERRNOLONGPTR SBTC_RELEASESTRPTR FDCB_FREE
FDCB_ALLOC FDCB_CHECK HOST_NOT_FOUND TRY_AGAIN NO_RECOVERY NO_DATA AI_PASSIVE AI_CANONNAME NI_NOFQDN
NI_NUMERICHOST NI_NAMEREQD NI_NUMERICSERV NI_DGRAM EAI_ADDRFAMILY EAI_AGAIN EAI_BADFLAGS EAI_FAIL
EAI_FAMILY EAI_MEMORY EAI_NODATA EAI_NONAME EAI_SERVICE EAI_SOCKTYPE EAI_SYSTEM LOG_PRIMASK LOG_FACMASK
LOG_USER LOG_PID RIPTIDECPU_M68KREG RIPTIDECPU_PPCV4 NGROUPS MAXLOGNAME UGT_ERRNOBPTR UGT_ERRNOWPTR
UGT_ERRNOLPTR UGT_INTRMASK UGT_OWNER'''.split()
# rt_bsd.h / rt_errno.h constants: RT_X must equal the SDK's X
RT_CONSTS = '''AF_INET SOCK_STREAM SOCK_DGRAM SOCK_RAW SOL_SOCKET SO_DEBUG SO_ACCEPTCONN SO_REUSEADDR
SO_KEEPALIVE SO_DONTROUTE SO_BROADCAST SO_USELOOPBACK SO_LINGER SO_OOBINLINE SO_REUSEPORT SO_SNDBUF
SO_RCVBUF SO_SNDLOWAT SO_RCVLOWAT SO_SNDTIMEO SO_RCVTIMEO SO_ERROR SO_TYPE MSG_OOB MSG_PEEK
MSG_DONTROUTE MSG_EOR MSG_TRUNC MSG_CTRUNC MSG_WAITALL MSG_DONTWAIT IP_OPTIONS IP_HDRINCL IP_TOS
IP_TTL IP_RECVDSTADDR IP_MULTICAST_IF IP_MULTICAST_TTL IP_MULTICAST_LOOP IP_ADD_MEMBERSHIP
IP_DROP_MEMBERSHIP TCP_NODELAY TCP_MAXSEG FIONREAD FIONBIO FIOASYNC FIOSETOWN FIOGETOWN SIOCATMARK
SIOCSPGRP SIOCGPGRP SIOCSIFADDR SIOCSIFDSTADDR SIOCSIFFLAGS SIOCGIFFLAGS SIOCSIFBRDADDR SIOCSIFNETMASK
SIOCGIFMETRIC SIOCSIFMETRIC SIOCDIFADDR SIOCGIFADDR SIOCGIFDSTADDR SIOCGIFBRDADDR SIOCGIFCONF
SIOCGIFNETMASK SIOCGIFMTU SIOCSIFMTU EPERM ENOENT EINTR EBADF ENOMEM EACCES EFAULT EINVAL EMFILE EPIPE
EWOULDBLOCK EINPROGRESS EALREADY ENOTSOCK EDESTADDRREQ EMSGSIZE EPROTOTYPE ENOPROTOOPT
EPROTONOSUPPORT ESOCKTNOSUPPORT EOPNOTSUPP EPFNOSUPPORT EAFNOSUPPORT EADDRINUSE EADDRNOTAVAIL ENETDOWN
ENETUNREACH ENETRESET ECONNABORTED ECONNRESET ENOBUFS EISCONN ENOTCONN ESHUTDOWN ETOOMANYREFS ETIMEDOUT
ECONNREFUSED ELOOP ENAMETOOLONG EHOSTDOWN EHOSTUNREACH ENOTEMPTY SIOCADDRT SIOCDELRT SIOCAIFADDR
RTF_UP RTF_GATEWAY RTF_HOST RTF_REJECT RTF_DYNAMIC RTF_MASK RTF_STATIC'''.split()
# Roadshow SDK (libraries/bsdsocket.h, net/bpf.h, net/route.h, netinet/*_var.h, netdb.h)
def R(mine, ref, pairs):
    """Our struct against a reference one with other field names."""
    out = [('struct ' + mine, None, 'struct ' + ref, None)]
    out += [('struct ' + mine, a, 'struct ' + ref, b) for a, b in pairs]
    return out


ROADSHOW_STRUCTS = (
    S('AddressAllocationMessage', 'aam_Reserved', 'aam_Result', 'aam_Version', 'aam_Protocol',
      'aam_InterfaceName', 'aam_Timeout', 'aam_LeaseTime', 'aam_RequestedAddress', 'aam_ClientIdentifier',
      'aam_Address', 'aam_ServerAddress', 'aam_SubnetMask', 'aam_NAKMessage', 'aam_NAKMessageSize',
      'aam_RouterTable', 'aam_RouterTableSize', 'aam_DNSTable', 'aam_DNSTableSize', 'aam_StaticRouteTable',
      'aam_StaticRouteTableSize', 'aam_HostName', 'aam_HostNameSize', 'aam_DomainName', 'aam_DomainNameSize',
      'aam_BOOTPMessage', 'aam_BOOTPMessageSize', 'aam_LeaseExpires', 'aam_Unicast') +
    S('DomainNameServerNode', 'dnsn_Size', 'dnsn_Address', 'dnsn_UseCount') +
    S('RoadshowDataNode', 'rdn_Name', 'rdn_Flags', 'rdn_Type', 'rdn_Length', 'rdn_Data') +
    S('ConnectMonitorMsg', 'cmm_Size', 'cmm_Caller', 'cmm_Socket', 'cmm_Name', 'cmm_NameLen') +
    S('BindMonitorMsg', 'bmm_Size', 'bmm_Caller', 'bmm_Socket', 'bmm_Name', 'bmm_NameLen') +
    S('SendMonitorMessage', 'smm_Size', 'smm_Caller', 'smm_Socket', 'smm_Buffer', 'smm_Len', 'smm_Flags',
      'smm_To', 'smm_ToLen', 'smm_Msg') +
    R('ProtocolMonitorMessage', 'TCPConnectMonitorMessage',
      (('pm_Size', 'tcmm_Size'), ('pm_Src', 'tcmm_Src'), ('pm_Dst', 'tcmm_Dst'), ('pm_Header', 'tcmm_TCP'))) +
    R('ProtocolMonitorMessage', 'UDPMonitorMessage',
      (('pm_Size', 'umm_Size'), ('pm_Src', 'umm_Src'), ('pm_Dst', 'umm_Dst'), ('pm_Header', 'umm_UDP'))) +
    R('ProtocolMonitorMessage', 'ICMPMonitorMessage',
      (('pm_Size', 'imm_Size'), ('pm_Src', 'imm_Src'), ('pm_Dst', 'imm_Dst'), ('pm_Header', 'imm_ICMP'))) +
    S('PacketMonitorMessage', 'pmm_Size', 'pmm_Direction', 'pmm_LinkLayerData', 'pmm_LinkLayerSize',
      'pmm_PacketData', 'pmm_PacketSize') +
    S('ErrorHookMsg', 'ehm_Size', 'ehm_Action', 'ehm_Code') +
    S('LogHookMessage', 'lhm_Size', 'lhm_Priority', 'lhm_Date', 'lhm_Tag', 'lhm_ID', 'lhm_Message') +
    S('SANA2CopyStats') +
    R('rs_addrinfo', 'addrinfo', [(f, f) for f in ('ai_flags', 'ai_family', 'ai_socktype', 'ai_protocol',
                                                   'ai_addrlen', 'ai_addr', 'ai_canonname', 'ai_next')]) +
    [('SBQUAD_T', None, 'SBQUAD_T', None)] +
    R('rt_bpf_insn', 'bpf_insn', (('code', 'code'), ('jt', 'jt'), ('jf', 'jf'), ('k', 'k'))) +
    R('rt_bpf_program', 'bpf_program', (('bf_len', 'bf_len'), ('bf_insns', 'bf_insns'))) +
    R('rt_bpf_stat', 'bpf_stat', (('bs_recv', 'bs_recv'), ('bs_drop', 'bs_drop'))) +
    R('rt_bpf_version', 'bpf_version', (('bv_major', 'bv_major'), ('bv_minor', 'bv_minor'))) +
    [('RT_BPF_HDRLEN', '=', 'struct bpf_hdr', None),
     ('RT_RTM_HDRLEN', '=', 'struct rt_msghdr', None),
     ('RT_RTM_OFS_INDEX', '=', 'struct rt_msghdr', 'rtm_index'),
     ('RT_RTM_OFS_FLAGS', '=', 'struct rt_msghdr', 'rtm_flags'),
     ('RT_RTM_OFS_ADDRS', '=', 'struct rt_msghdr', 'rtm_addrs'),
     ('RT_RTM_OFS_USE', '=', 'struct rt_msghdr', 'rtm_use'),
     ('RT_RTM_OFS_RMX', '=', 'struct rt_msghdr', 'rtm_rmx'),
     ('RT_BSD_ICMPSTAT_SIZE', '=', 'struct icmpstat', None),
     ('RT_BSD_IGMPSTAT_SIZE', '=', 'struct igmpstat', None),
     ('RT_BSD_IPSTAT_SIZE', '=', 'struct ipstat', None),
     ('RT_BSD_MBSTAT_SIZE', '=', 'struct mbstat', None),
     ('RT_BSD_MRTSTAT_SIZE', '=', 'struct mrtstat', None),
     ('RT_BSD_RTSTAT_SIZE', '=', 'struct rtstat', None),
     ('RT_BSD_TCPSTAT_SIZE', '=', 'struct tcpstat', None),
     ('RT_BSD_UDPSTAT_SIZE', '=', 'struct udpstat', None),
     ('RT_BSD_PCD_SIZE', '=', 'struct protocol_connection_data', None)])
ROADSHOW_CONSTS = ('''SBTC_NUM_PACKET_FILTER_CHANNELS SBTC_HAVE_ROUTING_API SBTC_UDP_CHECKSUM
SBTC_IP_FORWARDING SBTC_IP_DEFAULT_TTL SBTC_ICMP_MASK_REPLY SBTC_ICMP_SEND_REDIRECTS SBTC_HAVE_INTERFACE_API
SBTC_ICMP_PROCESS_ECHO SBTC_ICMP_PROCESS_TSTAMP SBTC_HAVE_MONITORING_API SBTC_CAN_SHARE_LIBRARY_BASES
SBTC_LOG_FILE_NAME SBTC_HAVE_STATUS_API SBTC_HAVE_DNS_API SBTC_LOG_HOOK SBTC_SYSTEM_STATUS
SBTC_SIG_ADDRESS_CHANGE_MASK SBTC_IPF_API_VERSION SBTC_HAVE_LOCAL_DATABASE_API SBTC_HAVE_ADDRESS_CONVERSION_API
SBTC_HAVE_KERNEL_MEMORY_API SBTC_IP_FILTER_HOOK SBTC_HAVE_SERVER_API SBTC_GET_BYTES_RECEIVED SBTC_GET_BYTES_SENT
SBTC_IDN_DEFAULT_CHARACTER_SET SBTC_HAVE_ROADSHOWDATA_API SBTC_ERROR_HOOK SBTC_HAVE_GETHOSTADDR_R_API IDNCS_ASCII
SBSYSSTAT_Interfaces SBSYSSTAT_PTP_Interfaces SBSYSSTAT_BCast_Interfaces SBSYSSTAT_Resolver SBSYSSTAT_Routes
SBSYSSTAT_DefaultRoute IR_Process IR_Ignore IR_Drop EHMA_Set_errno EHMA_Set_h_errno
RTA_Destination RTA_Gateway RTA_DefaultGateway RTA_DestinationHost RTA_DestinationNet
IFA_IPType IFA_ARPType IFA_NumReadRequests IFA_NumWriteRequests IFA_NumARPRequests IFA_PacketFilterMode
IFA_PointToPoint IFA_Reserved0 IFA_Multicast IFA_DownGoesOffline IFA_ReportOffline IFA_RequiresInitDelay
IFA_CopyMode IFA_HardwareAddress IFA_SetDebugMode IFA_LimitMTU
IFC_Address IFC_NetMask IFC_DestinationAddress IFC_BroadcastAddress IFC_Metric IFC_AddAliasAddress
IFC_DeleteAliasAddress IFC_State IFC_GetPeerAddress IFC_GetDNS IFC_AssociatedRoute IFC_AssociatedDNS
IFC_ReleaseAddress IFC_SetDebugMode IFC_Complete IFC_LimitMTU
IFQ_DeviceName IFQ_DeviceUnit IFQ_HardwareAddressSize IFQ_HardwareAddress IFQ_MTU IFQ_BPS IFQ_HardwareType
IFQ_PacketsReceived IFQ_PacketsSent IFQ_BadData IFQ_Overruns IFQ_UnknownTypes IFQ_LastStart IFQ_Address
IFQ_DestinationAddress IFQ_BroadcastAddress IFQ_NetMask IFQ_Metric IFQ_State IFQ_AddressBindType
IFQ_AddressLeaseExpires IFQ_PrimaryDNSAddress IFQ_SecondaryDNSAddress IFQ_NumReadRequests IFQ_MaxReadRequests
IFQ_NumWriteRequests IFQ_MaxWriteRequests IFQ_GetBytesIn IFQ_GetBytesOut IFQ_GetDebugMode IFQ_GetSANA2CopyStats
IFQ_NumReadRequestsPending IFQ_NumWriteRequestsPending IFQ_HardwareMTU IFQ_OutputDrops IFQ_InputDrops
IFQ_OutputErrors IFQ_InputErrors IFQ_OutputMulticasts IFQ_InputMulticasts IFQ_IPDrops IFQ_ARPDrops
IFABT_Unknown IFABT_Static IFABT_Dynamic SM_Offline SM_Online SM_Down SM_Up
MHT_ICMP MHT_UDP MHT_TCP_Connect MHT_Connect MHT_Send MHT_Packet MHT_Bind MA_Continue MA_Ignore MA_Drop
MA_DropWithReset PMMD_Receive PMMD_Send NETWORKSTATUS_VERSION
AAM_VERSION AAM_VERSION_MINIMUM AAM_TIMEOUT_MIN AAMR_Success AAMR_Aborted AAMR_InterfaceNotKnown
AAMR_InterfaceWrongType AAMR_AddressKnown AAMR_VersionUnknown AAMR_NoMemory AAMR_Timeout AAMR_AddressInUse
AAMR_AddrChangeFailed AAMR_MaskChangeFailed AAMR_Busy AAMR_Ignored AAMP_BOOTP AAMP_DHCP AAMP_SLOWAUTO AAMP_FASTAUTO
DHCP_INFINITE_LEASE_TIME CAAMTA_Timeout CAAMTA_LeaseTime CAAMTA_RequestedAddress CAAMTA_ClientIdentifier
CAAMTA_NAKMessageSize CAAMTA_RouterTableSize CAAMTA_DNSTableSize CAAMTA_StaticRouteTableSize
CAAMTA_HostNameSize CAAMTA_DomainNameSize CAAMTA_BOOTPMessageSize CAAMTA_RecordLeaseExpiration
CAAMTA_ReplyPort CAAMTA_RequestUnicast CAAME_Success CAAME_Invalid_result_ptr CAAME_Not_enough_memory
CAAME_Invalid_version CAAME_Invalid_protocol CAAME_Invalid_interface_name CAAME_Interface_not_found
CAAME_Invalid_client_identifier CAAME_Client_identifier_too_short CAAME_Client_identifier_too_long
RDNT_Integer RDNF_ReadOnly ORD_ReadAccess ORD_WriteAccess
RS_AI_PASSIVE=AI_PASSIVE RS_AI_CANONNAME=AI_CANONNAME RS_AI_NUMERICHOST=AI_NUMERICHOST RS_AI_EXT=AI_EXT
RS_AI_NUMERICSERV=AI_NUMERICSERV RS_NI_NUMERICHOST=NI_NUMERICHOST RS_NI_NUMERICSERV=NI_NUMERICSERV
RS_NI_NOFQDN=NI_NOFQDN RS_NI_NAMEREQD=NI_NAMEREQD RS_NI_DGRAM=NI_DGRAM RS_NI_WITHSCOPEID=NI_WITHSCOPEID
RS_EAI_BADFLAGS=EAI_BADFLAGS RS_EAI_NONAME=EAI_NONAME RS_EAI_AGAIN=EAI_AGAIN RS_EAI_FAIL=EAI_FAIL
RS_EAI_NODATA=EAI_NODATA RS_EAI_FAMILY=EAI_FAMILY RS_EAI_SOCKTYPE=EAI_SOCKTYPE RS_EAI_SERVICE=EAI_SERVICE
RS_EAI_ADDRFAMILY=EAI_ADDRFAMILY RS_EAI_MEMORY=EAI_MEMORY RS_EAI_SYSTEM=EAI_SYSTEM RS_EAI_BADHINTS=EAI_BADHINTS
RS_EAI_PROTOCOL=EAI_PROTOCOL
RT_BPF_MAXINSNS=BPF_MAXINSNS RT_BPF_MAXBUFSIZE=BPF_MAXBUFSIZE RT_BPF_MINBUFSIZE=BPF_MINBUFSIZE
RT_BPF_ALIGNMENT=BPF_ALIGNMENT RT_BPF_MAJOR_VERSION=BPF_MAJOR_VERSION RT_BPF_MINOR_VERSION=BPF_MINOR_VERSION
RT_DLT_NULL=DLT_NULL RT_DLT_EN10MB=DLT_EN10MB RT_BIOCGBLEN=BIOCGBLEN RT_BIOCSBLEN=BIOCSBLEN
RT_BIOCSETF=BIOCSETF RT_BIOCFLUSH=BIOCFLUSH RT_BIOCPROMISC=BIOCPROMISC RT_BIOCGDLT=BIOCGDLT
RT_BIOCGETIF=BIOCGETIF RT_BIOCSETIF=BIOCSETIF RT_BIOCSRTIMEOUT=BIOCSRTIMEOUT RT_BIOCGRTIMEOUT=BIOCGRTIMEOUT
RT_BIOCGSTATS=BIOCGSTATS RT_BIOCIMMEDIATE=BIOCIMMEDIATE RT_BIOCVERSION=BIOCVERSION
RT_BPF_LD=BPF_LD RT_BPF_LDX=BPF_LDX RT_BPF_ST=BPF_ST RT_BPF_STX=BPF_STX RT_BPF_ALU=BPF_ALU RT_BPF_JMP=BPF_JMP
RT_BPF_RET=BPF_RET RT_BPF_MISC=BPF_MISC RT_BPF_W=BPF_W RT_BPF_H=BPF_H RT_BPF_B=BPF_B RT_BPF_IMM=BPF_IMM
RT_BPF_ABS=BPF_ABS RT_BPF_IND=BPF_IND RT_BPF_MEM=BPF_MEM RT_BPF_LEN=BPF_LEN RT_BPF_MSH=BPF_MSH
RT_BPF_ADD=BPF_ADD RT_BPF_SUB=BPF_SUB RT_BPF_MUL=BPF_MUL RT_BPF_DIV=BPF_DIV RT_BPF_OR=BPF_OR RT_BPF_AND=BPF_AND
RT_BPF_LSH=BPF_LSH RT_BPF_RSH=BPF_RSH RT_BPF_NEG=BPF_NEG RT_BPF_JA=BPF_JA RT_BPF_JEQ=BPF_JEQ RT_BPF_JGT=BPF_JGT
RT_BPF_JGE=BPF_JGE RT_BPF_JSET=BPF_JSET RT_BPF_K=BPF_K RT_BPF_X=BPF_X RT_BPF_A=BPF_A RT_BPF_TAX=BPF_TAX
RT_BPF_TXA=BPF_TXA RT_RTM_VERSION=RTM_VERSION RT_RTM_GET=RTM_GET RT_RTA_DST=RTA_DST RT_RTA_GATEWAY=RTA_GATEWAY
RT_RTA_NETMASK=RTA_NETMASK RT_RTA_IFA=RTA_IFA RT_NETSTATUS_ICMP=NETSTATUS_icmp RT_NETSTATUS_IGMP=NETSTATUS_igmp
RT_NETSTATUS_IP=NETSTATUS_ip RT_NETSTATUS_MB=NETSTATUS_mb RT_NETSTATUS_MRT=NETSTATUS_mrt RT_NETSTATUS_RT=NETSTATUS_rt
RT_NETSTATUS_TCP=NETSTATUS_tcp RT_NETSTATUS_UDP=NETSTATUS_udp RT_NETSTATUS_TCP_SOCKETS=NETSTATUS_tcp_sockets
RT_NETSTATUS_UDP_SOCKETS=NETSTATUS_udp_sockets''').split()

# AmiTCP SDK: the ARP ioctls (struct arpreq is AmiTCP specific: 18 byte arp_ha)
AMITCP_ARP_CONSTS = '''SIOCSARP SIOCGARP SIOCDARP ATF_INUSE ATF_COM ATF_PERM ATF_PUBL'''.split()


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode:
        sys.stderr.write(' '.join(cmd) + '\n' + r.stdout + r.stderr)
        raise SystemExit(1)
    return r


def our_values(tmp, items, consts, includes):
    """Compile our headers and return the numeric values of items/consts."""
    exprs = []
    for mine, field, _, _ in items:
        if field == '=':
            exprs.append(mine)
        elif field is None:
            exprs.append('sizeof(%s)' % mine)
        else:
            exprs.append('offsetof(%s, %s)' % (mine, field))
    exprs += consts
    src = os.path.join(tmp, 'ours.c')
    with open(src, 'w') as f:
        f.write('#include <stddef.h>\n')
        for i in includes:
            f.write('#include "%s"\n' % i)
        f.write('const unsigned long __attribute__((section(".rodata.vals"))) vals[] = {\n')
        f.write(',\n'.join('\t(unsigned long)(%s)' % e for e in exprs))
        f.write('\n};\n')
    gi = run([CC, '-print-file-name=include']).stdout.strip()
    obj = os.path.join(tmp, 'ours.o')
    run([CC, '-m68020', '-ffreestanding', '-nostdinc', '-isystem', gi,
         '-I', os.path.join(ROOT, 'src/amiga/include'), '-I', os.path.join(ROOT, 'src/amiga/os'),
         '-I', os.path.join(ROOT, 'src/amiga'), '-I', os.path.join(ROOT, 'include/rt'),
         '-c', src, '-o', obj])
    binf = os.path.join(tmp, 'ours.bin')
    run([OBJCOPY, '-O', 'binary', '-j', '.rodata.vals', obj, binf])
    data = open(binf, 'rb').read()
    return list(struct.unpack('>%dI' % (len(data) // 4), data))


def check_against(tmp, name, items, consts, our_inc, ref_inc, ref_dirs, defines=(), rt_consts=()):
    # a constant "OURS=THEIRS" has another name in the reference
    vals = our_values(tmp, items, [c.split('=')[0] for c in consts] + ['RT_' + c for c in rt_consts], our_inc)
    src = os.path.join(tmp, 'ref_%s.c' % name)
    with open(src, 'w') as f:
        for d in defines:
            f.write('#define %s\n' % d)
        f.write('#include <stddef.h>\n')
        for i in ref_inc:
            f.write('#include <%s>\n' % i)
        n = 0
        for mine, field, ref, rfield in items:
            if rfield is None:
                e = 'sizeof(%s)' % ref
            else:
                e = 'offsetof(%s, %s)' % (ref, rfield)
            f.write('_Static_assert((unsigned long)(%s) == %uUL, "%s.%s: ours=%u");\n'
                    % (e, vals[n], mine, field or 'sizeof', vals[n]))
            n += 1
        for c in consts + list(rt_consts):
            rc = c.split('=')[-1] if '=' in c else COMPAT_CONSTS.get(c, c)
            f.write('_Static_assert((unsigned long)(%s) == %uUL, "%s: ours=%u");\n' % (rc, vals[n], c.split('=')[0], vals[n]))
            n += 1
    gi = run([CC, '-print-file-name=include']).stdout.strip()
    cmd = [CC, '-m68020', '-std=gnu89', '-fsyntax-only', '-ffreestanding', '-nostdinc', '-isystem', gi,
           '-w', '-Wno-error']
    for d in ref_dirs:
        cmd += ['-I', d]
    r = subprocess.run(cmd + [src], capture_output=True, text=True)
    errs = [l for l in r.stderr.splitlines() if 'static assertion failed' in l or 'error' in l]
    if r.returncode:
        for l in errs[:60]:
            print('  ' + l)
        print('FAIL %s: %d problems' % (name, len(errs)))
        return False
    print('ok   %s: %d structure fields/sizes, %d constants' % (name, len(items), len(consts) + len(rt_consts)))
    return True


def parse_fd(path):
    funcs = {}
    bias = 0
    for line in open(path, encoding='latin-1'):
        line = line.strip()
        if line.startswith('##bias'):
            bias = int(line.split()[1])
        elif line.startswith('##') or line.startswith('*') or not line:
            continue
        else:
            m = re.match(r'(\w+)\((.*?)\)\((.*?)\)', line)
            if m:
                regs = [r.strip().lower() for r in re.split('[,/]', m.group(3)) if r.strip()]
                funcs[m.group(1)] = (bias, regs)
            bias += 6
    return funcs


def parse_sfd(path):
    """An SFD file: {name: (bias, regs)}, as parse_fd()."""
    funcs = {}
    bias = 30
    skip = False
    for line in open(path, encoding='latin-1'):
        line = line.strip()
        if not line or line.startswith('*'):
            continue
        if line.startswith('==bias'):
            bias = int(line.split()[1])
        elif line.startswith('==reserve'):
            bias += 6 * int(line.split()[1])
        elif line.startswith('==varargs'):
            skip = True
        elif line.startswith('=='):
            continue
        else:
            # the name before the first '(', the registers in the last ( )
            # (an argument may be a function pointer)
            m = re.match(r'.*?\b(\w+)\s*\(', line)
            r = re.search(r'\)\s*\(([^()]*)\)\s*$', line)
            if not m or not r:
                continue
            if skip:              # the varargs stub shares the previous vector
                skip = False
                continue
            regs = [x.strip().lower() for x in re.split('[,/]', r.group(1)) if x.strip()]
            funcs[m.group(1)] = (bias, regs)
            bias += 6
    return funcs


def check_lvos(table, lib, fd, rename=None, allow_extra=(), max_bias=None):
    libs = gen_lvos.parse(table)
    ok = True
    ref = parse_sfd(fd) if fd.endswith('.sfd') else parse_fd(fd)
    n = 0
    for f in libs[lib].funcs:
        if (f.bias <= 24 and 'resource' not in libs[lib].opts) or f.name in allow_extra:
            continue
        if max_bias and f.bias > max_bias:
            continue          # beyond the reference API (the Roadshow extensions)
        name = rename(f.name) if rename else f.name
        if name not in ref:
            print('  %s: %s not in %s' % (lib, f.name, os.path.basename(fd)))
            ok = False
            continue
        rb, rregs = ref[name]
        regs = [r for t, a, r in f.args]
        if rb != f.bias or rregs != regs:
            print('  %s.%s: ours -%d %s, reference -%d %s' % (lib, f.name, f.bias, regs, rb, rregs))
            ok = False
        n += 1
    print('%s %s: %d vectors match %s' % ('ok  ' if ok else 'FAIL', lib, n, os.path.basename(fd)))
    return ok


def check_amissl():
    """src/amiga/cmd/amissl_lvos.txt against AmiSSL's own SFD files:
    AMISSL6_SFD and AMISSL5_SFD, the include/sfd folders of a 6.x and a
    5.x checkout of github.com/jens-maus/amissl (each has amissl_lib.sfd and
    amisslmaster_lib.sfd)."""
    ok = True
    t = os.path.join(ROOT, 'src/amiga/cmd/amissl_lvos.txt')
    for env, lib in (('AMISSL6_SFD', 'amissl6'), ('AMISSL5_SFD', 'amissl5')):
        d = os.environ.get(env)
        if not d or not os.path.isfile(os.path.join(d, 'amissl_lib.sfd')):
            print('SKIP %s: set %s to the include/sfd folder of an AmiSSL checkout' % (lib, env))
            continue
        ok &= check_lvos(t, lib, os.path.join(d, 'amissl_lib.sfd'))
        ok &= check_lvos(t, 'amisslmaster', os.path.join(d, 'amisslmaster_lib.sfd'))
    return ok


def main():
    if os.environ.get('AMISSL6_SFD') or os.environ.get('AMISSL5_SFD'):
        if not check_amissl():
            return 1
    ndk = os.environ.get('NDK')
    compat = os.environ.get('COMPAT_SDK')
    # MUI_SDK: the Developer drawer of mui38dev.lha (C/Include, FD)
    amitcp = os.environ.get('AMITCP_SDK')
    if not ndk or not os.path.isdir(ndk):
        print('SKIP: set NDK=<path to NDK3.2> (and COMPAT_SDK, AMITCP_SDK)')
        return 0
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        inc = os.path.join(ndk, 'Include_H')
        ok &= check_against(tmp, 'ndk', NDK_STRUCTS, NDK_CONSTS, ['exec.h', 'dos.h', 'devices.h'],
                            ['exec/types.h', 'exec/execbase.h', 'exec/semaphores.h', 'exec/io.h', 'exec/devices.h',
                             'exec/memory.h', 'exec/errors.h', 'exec/interrupts.h', 'hardware/intbits.h', 'devices/timer.h', 'libraries/locale.h', 'dos/dos.h',
                             'dos/dosextens.h', 'dos/dosasl.h', 'dos/var.h', 'dos/dostags.h', 'utility/tagitem.h', 'utility/hooks.h'],
                            [inc])
        ok &= check_against(tmp, 'ndk-gui', GUI_STRUCTS, GUI_CONSTS, ['exec.h', 'dos.h', 'intuition.h'],
                            ['exec/types.h', 'intuition/intuition.h', 'intuition/screens.h',
                             'intuition/classes.h', 'intuition/classusr.h', 'libraries/gadtools.h',
                             'graphics/text.h', 'graphics/rastport.h', 'graphics/view.h', 'devices/inputevent.h',
                             'workbench/startup.h', 'workbench/workbench.h'], [inc])
        mui = os.environ.get('MUI_SDK')
        if mui and os.path.isdir(mui):
            ok &= check_against(tmp, 'mui-sdk', MUI_STRUCTS, MUI_CONSTS,
                                ['exec.h', 'intuition.h', os.path.join(ROOT, 'tests/amiga/mui_check.h')],
                                ['exec/types.h', 'libraries/mui.h', 'libraries/asl.h'],
                                [os.path.join(mui, 'C', 'Include'), inc], rt_consts=MUI_RT_CONSTS)
            ok &= check_lvos(os.path.join(ROOT, 'src/amiga/prefs/mui_lvos.txt'), 'muimaster',
                             os.path.join(mui, 'FD', 'muimaster_lib.fd'))
        sana = os.path.join(ndk, 'SANA+RoadshowTCP-IP', 'include')
        if os.path.isdir(sana):
            ok &= check_against(tmp, 'sana2', SANA_STRUCTS, SANA_CONSTS, ['exec.h', 'devices.h'],
                                ['devices/timer.h', 'devices/sana2.h', 'devices/sana2specialstats.h'], [sana, inc])
        if compat and os.path.isdir(compat):
            ni = os.path.join(compat, 'netinclude')
            refs = ['sys/types.h', 'sys/uio.h', 'sys/socket.h', 'sys/ioctl.h', 'sys/errno.h', 'netinet/in.h',
                    'netinet/tcp.h', 'net/if.h', 'net/route.h', 'netdb.h', 'bsdsocket/socketbasetags.h',
                    'sys/syslog.h', COMPAT_HDR, 'libraries/usergroup.h']
            ok &= check_against(tmp, 'compat-sdk', NET_STRUCTS, NET_CONSTS,
                                ['exec.h', 'amiga_net.h', 'rt_bsd.h', 'rt_errno.h', 'rt_ip.h'], refs, [ni, inc, os.path.join(ROOT, 'src/amiga/include')],
                                rt_consts=RT_CONSTS)
            fdd = os.path.join(compat, 'fd')
            t = os.path.join(ROOT, 'src/amiga/lib_lvos.txt')
            ok &= check_lvos(t, 'bsdsocket', os.path.join(fdd, 'socket_lib.fd'), max_bias=300)
            ok &= check_lvos(t, 'riptide', os.path.join(fdd, COMPAT_FD), rename=compat_name,
                             allow_extra=('RiptideReserved53',))
            ok &= check_lvos(t, 'usergroup', os.path.join(fdd, 'usergroup_lib.fd'))
            m = [f for f in gen_lvos.parse(t)['riptide'].funcs]
            if max(f.bias for f in m) != 522:
                print('FAIL riptide: table must extend to -522 (compat alias)')
                ok = False
        if amitcp and os.path.isdir(amitcp):
            ni = os.path.join(amitcp, 'netinclude')
            items = (S('passwd', 'pw_name', 'pw_passwd', 'pw_uid', 'pw_gid', 'pw_gecos', 'pw_dir',
                       'pw_shell') +
                     S('group', 'gr_name', 'gr_passwd', 'gr_gid', 'gr_mem') +
                     S('utmp', 'ut_time', 'ut_sid', 'ut_name', 'ut_host') +
                     S('lastlog', 'll_time', 'll_uid', 'll_name', 'll_host'))
            ok &= check_against(tmp, 'amitcp-sdk', items, ['UT_NAMESIZE', 'UT_HOSTSIZE'],
                                ['exec.h', 'amiga_net.h'], ['sys/types.h', 'pwd.h', 'grp.h', 'utmp.h'],
                                [ni, inc])
            arp = S('rt_arpreq', 'arp_pa', 'arp_ha', 'arp_flags', ref='arpreq')
            ok &= check_against(tmp, 'amitcp-arp', arp, [], ['exec.h', 'rt_bsd.h'],
                                ['sys/types.h', 'sys/socket.h', 'sys/ioctl.h', 'net/if_arp.h'],
                                [ni, inc], defines=('AMITCP', 'KERNEL'), rt_consts=AMITCP_ARP_CONSTS)
            fdd = os.path.join(amitcp, 'netinclude', 'fd')
            if os.path.isdir(fdd):
                t = os.path.join(ROOT, 'src/amiga/lib_lvos.txt')
                for lib, fdn in (('bsdsocket', 'bsdsocket_lib.fd'), ('usergroup', 'usergroup_lib.fd')):
                    if os.path.exists(os.path.join(fdd, fdn)):
                        ok &= check_lvos(t, lib, os.path.join(fdd, fdn), max_bias=300)
        rs = os.environ.get('ROADSHOW_SDK') or os.path.join(ndk, 'SANA+RoadshowTCP-IP')
        if os.path.isfile(os.path.join(rs, 'sfd', 'bsdsocket_lib.sfd')):
            t = os.path.join(ROOT, 'src/amiga/lib_lvos.txt')
            ok &= check_lvos(t, 'bsdsocket', os.path.join(rs, 'sfd', 'bsdsocket_lib.sfd'))
            if max(f.bias for f in gen_lvos.parse(t)['bsdsocket'].funcs) != 822:
                print('FAIL bsdsocket: table must extend to -822 (Roadshow getnameinfo())')
                ok = False
            ni = os.path.join(rs, 'netinclude')
            # its headers include a few C library headers they need nothing from
            stub = os.path.join(tmp, 'libc')
            os.makedirs(stub, exist_ok=True)
            for h in ('stdlib.h', 'string.h', 'stdio.h', 'stddef.h'):
                if h != 'stddef.h':
                    open(os.path.join(stub, h), 'w').close()
            ok &= check_against(tmp, 'roadshow', ROADSHOW_STRUCTS, ROADSHOW_CONSTS,
                                ['exec.h', 'dos.h', 'roadshow.h', 'rt_bpf.h', 'rt_bsdinfo.h'],
                                ['exec/types.h', 'exec/ports.h', 'dos/dos.h', 'utility/hooks.h',
                                 'sys/socket.h', 'sys/ioctl.h', 'net/if.h', 'net/route.h', 'net/bpf.h',
                                 'netinet/in.h', 'netinet/in_systm.h', 'netinet/ip.h', 'netinet/ip_var.h',
                                 'netinet/ip_icmp.h', 'netinet/icmp_var.h', 'netinet/igmp_var.h',
                                 'netinet/udp.h', 'netinet/udp_var.h', 'netinet/tcp.h', 'netinet/tcp_var.h',
                                 'netinet/ip_mroute.h', 'sys/mbuf.h', 'netdb.h', 'libraries/bsdsocket.h'],
                                [ni, inc, stub])
        else:
            print('SKIP roadshow: no %s/sfd/bsdsocket_lib.sfd (set ROADSHOW_SDK)' % rs)
        # the developer SDK's FD files (generated from the same table)
        ok &= check_lvos(os.path.join(ROOT, 'src/amiga/lib_lvos.txt'), 'riptide',
                         os.path.join(ROOT, 'sdk/fd/riptide_lib.fd'))
        ok &= check_lvos(os.path.join(ROOT, 'src/amiga/lib_lvos.txt'), 'bsdsocket',
                         os.path.join(ROOT, 'sdk/fd/bsdsocket_lib.fd'))
        t = os.path.join(ROOT, 'src/amiga/os/os_lvos.txt')
        for lib, fdn in (('exec', 'exec_lib.fd'), ('dos', 'dos_lib.fd'), ('timer', 'timer_lib.fd'),
                         ('locale', 'locale_lib.fd'), ('battclock', 'battclock_lib.fd'), ('rexxsyslib', 'rexxsyslib_lib.fd'),
                         ('intuition', 'intuition_lib.fd'), ('gadtools', 'gadtools_lib.fd'),
                         ('graphics', 'graphics_lib.fd'), ('icon', 'icon_lib.fd')):
            ok &= check_lvos(t, lib, os.path.join(ndk, 'FD', fdn))
    print('ALL OK' if ok else 'MISMATCHES FOUND')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
