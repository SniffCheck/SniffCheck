#pragma once

#define TDS3_POWER_ON_GPIO   15

#define TDS3_LCD_D0_GPIO     39
#define TDS3_LCD_D1_GPIO     40
#define TDS3_LCD_D2_GPIO     41
#define TDS3_LCD_D3_GPIO     42
#define TDS3_LCD_D4_GPIO     45
#define TDS3_LCD_D5_GPIO     46
#define TDS3_LCD_D6_GPIO     47
#define TDS3_LCD_D7_GPIO     48

#define TDS3_LCD_WR_GPIO      8
#define TDS3_LCD_RD_GPIO      9
#define TDS3_LCD_DC_GPIO      7
#define TDS3_LCD_CS_GPIO      6
#define TDS3_LCD_RST_GPIO     5
#define TDS3_LCD_BL_GPIO     38

#define TDS3_LCD_H_RES      170
#define TDS3_LCD_V_RES      320

#define TDS3_LCD_XFER_LINES  40
#define TDS3_LCD_MAX_XFER_BYTES (TDS3_LCD_H_RES * TDS3_LCD_XFER_LINES * 2)

#define TDS3_LCD_X_GAP       35
#define TDS3_LCD_Y_GAP        0

#define TDS3_TOUCH_I2C_PORT   0
#define TDS3_TOUCH_SDA_GPIO  18
#define TDS3_TOUCH_SCL_GPIO  17
#define TDS3_TOUCH_INT_GPIO  16
#define TDS3_TOUCH_RST_GPIO  21
#define TDS3_TOUCH_ADDR_CST816 0x15
#define TDS3_TOUCH_ADDR_CST328 0x1A

#define TDS3_CL_I2C_PORT      1
#define TDS3_CL_SDA_GPIO     43
#define TDS3_CL_SCL_GPIO     44
#define TDS3_CL_HZ       100000

#define TDS3_GPS_UART_NUM     1
#define TDS3_GPS_RX_GPIO      2
#define TDS3_GPS_TX_GPIO      3
#define TDS3_GPS_PPS_GPIO    10
#define TDS3_GPS_BAUD      9600

#define TDS3_BTN_BOOT_GPIO    0
#define TDS3_BTN_USER_GPIO   14
#define TDS3_BAT_ADC_GPIO     4

#define TDS3_SD_CLK_GPIO     11
#define TDS3_SD_D0_GPIO      12
#define TDS3_SD_CMD_GPIO     13
