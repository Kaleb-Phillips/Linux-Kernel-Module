/*
 * cipher.c - Character device driver for XOR-based text encryption
 *
 * This Linux kernel module implements a character device that performs
 * XOR-based encryption using an ioctl-configurable key.
 *
 * Author: Kaleb Phillips
 * Date: May 6 2025
 * Class: UTSA CS-4853-001 Advanced Systems Programming
 * License: GPL
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/errname.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/mutex.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Kaleb Phillips");
MODULE_DESCRIPTION("Character device driver for XOR - based text encryption");
MODULE_VERSION("1.0");

#define BUFFER_MAX 252
#define IOC_SET_KEY _IO(0x11, 0)
#define IOC_SET_KEY2 _IO(0x11, 1)

struct dev_data {
	char *buffer;
	char cipher_key;
	char key2;
	size_t data_len;
	struct mutex rw;
};
static struct dev_data *data;

static int cipher_dev_open(struct inode * inode, struct file * filep);
static int cipher_dev_close(struct inode * inode, struct file * filep);
static ssize_t cipher_dev_read(struct file * filep, char * __user buf, size_t count, loff_t * fpos);
static ssize_t cipher_dev_write(struct file * filep, const char * __user buf, size_t count, loff_t * fpos);
static long cipher_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg);

static struct file_operations cipher_fops = {
	.owner = THIS_MODULE,
	.open = cipher_dev_open,
	.release = cipher_dev_close,
	.read = cipher_dev_read,
	.write = cipher_dev_write,
	.unlocked_ioctl = cipher_dev_ioctl,
};

struct miscdevice cipher_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "xor-cipher",
	.fops = &cipher_fops,
};

static int cipher_dev_open(struct inode * inode, struct file * filep) {

	pr_info("%s: Open called\n", cipher_dev.name);

	data->cipher_key = 0xAA;
	data->key2 = 0;

	filep->private_data = data;

	return 0;
}

static int cipher_dev_close(struct inode * inode, struct file * filep) {
	pr_info("%s: Close called\n", cipher_dev.name);
	return 0;
}

static ssize_t cipher_dev_read(struct file * filep, char * __user buf, size_t count, loff_t * fpos) {
	pr_info("%s: Read called\n", cipher_dev.name);

	struct dev_data *read_data = (struct dev_data *) filep->private_data;

	// Acquire lock for file data
	if (mutex_lock_interruptible(&read_data->rw)) {
		pr_err("%s Read: failed to acquire access to file\n", cipher_dev.name);
		return -ENOLCK;
	}

	// Check for data to read
	if (read_data->data_len <= 0) {
		pr_err("%s Read: No data to read\n", cipher_dev.name);
		mutex_unlock(&read_data->rw);
		return 0;
	}
	// Check for end of file
	else if (*fpos >= read_data->data_len) {
		mutex_unlock(&read_data->rw);
		return 0;
	}

	// Truncate output if the string will not fit in the user space buffer
	if (read_data->data_len > count) {
		read_data->data_len = count;
	}
	// Ensure amount to read does not exceed the length of data
	else if (count > read_data->data_len) {
		count = read_data->data_len;
	}

	// Buffer to hold incrypted string
	char *encrypt;
        encrypt = kmalloc(read_data->data_len, GFP_KERNEL);
        if (!encrypt) {
                pr_err("%s Read: Unable to allocate memory for buffer\n", cipher_dev.name);
		mutex_unlock(&read_data->rw);
                return -ENOMEM;
        }

	// Xor input string with key
	int i;
	for (i = 0; i < read_data->data_len; i++) {

		encrypt[i] = (((read_data->buffer[i] + 1)*(read_data->key2+1))%257)-1;
		encrypt[i] ^= read_data->cipher_key;
		// Debug block
		//pr_info("read_data->buffer[%d] = %hhu\n", i, read_data->buffer[i]);
		//pr_info("encrypt[%d] = %hhu\n", i, encrypt[i]);
	}

	// Read encrypted string
	size_t bytes_not_written = copy_to_user(buf, encrypt, count);
	if (bytes_not_written > 0) {
		pr_err("%s Read: Bytes not written during copy to user\n", cipher_dev.name);
		// Free buffer memory
		if (encrypt) {
			kfree(encrypt);
		}
		mutex_unlock(&read_data->rw);
		return -EFAULT;
	}
	pr_info("%s: Read %zu bytes\n", cipher_dev.name, count);

	// Free buffer memory
	if (encrypt) {
                kfree(encrypt);
        }

	*fpos += count;
	mutex_unlock(&read_data->rw);

	return count;
}

static ssize_t cipher_dev_write(struct file * filep, const char * __user buf, size_t count, loff_t * fpos) {
	pr_info("%s: Write called\n", cipher_dev.name);

	struct dev_data *write_data = (struct dev_data *) filep->private_data;

	// Check if the string will fit in the buffer
	if (count > BUFFER_MAX) {
		pr_err("%s Write: String too long for buffer\n", cipher_dev.name);
		return EINVAL;
	}

	// Acquire lock for file data
	if (mutex_lock_interruptible(&write_data->rw)) {
		pr_err("%s Write: failed to acquire access to file\n", cipher_dev.name);
		return -ENOLCK;
	}

	// Write data to file
	size_t bytes_not_written = copy_from_user(write_data->buffer, buf, count);
        if (bytes_not_written > 0) {
		pr_err("%s Write: Bytes not written during copy from user\n", cipher_dev.name);
		mutex_unlock(&write_data->rw);
                return -EFAULT;
	}

	pr_info("%s: Wrote %zu bytes\n", cipher_dev.name, count);

	// Store the length of the last input string
	write_data->data_len = count;

	// Set file position to the beginning
	*fpos = 0;
	mutex_unlock(&write_data->rw);
	return count;
}

static long cipher_dev_ioctl(struct file *filep, unsigned int cmd, unsigned long arg) {

	pr_info("%s: Ioctl called\n", cipher_dev.name);

	struct dev_data *ioctl_data = (struct dev_data *) filep->private_data;

	// Determine the command passed in
	switch(cmd) {
		case IOC_SET_KEY:
			// Set the cipher key
			ioctl_data->cipher_key = arg;
			pr_info("%s Ioctl: Cipher key updated\n", cipher_dev.name);
			break;
		case IOC_SET_KEY2:
			ioctl_data->key2 = arg;
			pr_info("%s Ioctl: Cipher key2 updated\n", cipher_dev.name);
			break;
		default:
			pr_err("%s Ioctl: Unrecognized command\n", cipher_dev.name);
			return -ENOTTY;
	}
	return 0;
}

static int __init cipher_init(void) {
	pr_info("%s: Init called\n", cipher_dev.name);

	// Register device
	int ret = misc_register(&cipher_dev);
	if(ret < 0) {
		pr_err("%s: Unable to allocate minor number: %d (%s)\n", cipher_dev.name, ret, errname(ret));
		return ret;
	}

	// Allocate memory for data struct
	data = kmalloc(sizeof(*data), GFP_KERNEL);
	if (!data->buffer) {
                pr_err("%s Open: Unable to allocate memory for data structure\n", cipher_dev.name);
                return -ENOMEM;
        }
	
	// Allocate memory for buffer in data struct
	data->buffer = kmalloc(BUFFER_MAX, GFP_KERNEL);
        if (!data->buffer) {
                pr_err("%s Open: Unable to allocate memory for buffer\n", cipher_dev.name);
                return -ENOMEM;
        }
	data->data_len = 0;

	// Create mutex lock
	mutex_init(&(data->rw));

	pr_info("%s: Registered with minor number: %d\n", cipher_dev.name, cipher_dev.minor);

	return 0;
}

static void cipher_exit(void) {
	pr_info("%s: Exit called\n", cipher_dev.name);

	// Free memory, destroy mutex, and unregister device
	kfree(data->buffer);
	mutex_destroy(&(data->rw));
	kfree(data);
	misc_deregister(&cipher_dev);
}

module_init(cipher_init);
module_exit(cipher_exit);

