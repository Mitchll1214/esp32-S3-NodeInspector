cmake_minimum_required(VERSION 3.16)

# ESP-IDF must be exported in the environment (idf.py handles that).
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32-s3-proxy-inspector)
